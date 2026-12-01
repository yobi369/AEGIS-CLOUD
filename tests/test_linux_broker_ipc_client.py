"""Tests for broker IPC client delivery and durable reconciliation."""

import json
import os
import socket
from pathlib import Path
from threading import Thread
from uuid import uuid4

import pytest
from sqlalchemy.orm import sessionmaker

from aegis_cloud.broker_ipc_protocol import decode_broker_request_frame
from aegis_cloud.broker_job_state import BrokerIdempotencyConflict, BrokerJobState
from aegis_cloud.host_broker_protocol import BrokerAuthorizationEnvelope, BrokerJobRequest
from aegis_cloud.linux_broker_ipc_client import (
    BrokerDeliveryUnknown,
    BrokerIPCDisposition,
    BrokerIPCRejected,
    BrokerIPCTransportError,
    submit_broker_request,
)
from aegis_cloud.models import Organization
from aegis_cloud.sandbox_runtime import SandboxJobSpec
from aegis_cloud.sql_broker_job_store import SqlBrokerJobStore


def make_request(*, idempotency_key=None):
    from datetime import UTC, datetime, timedelta

    tenant_id, request_id, target_ref = uuid4(), uuid4(), uuid4()
    now = datetime.now(UTC)
    envelope = BrokerAuthorizationEnvelope(
        protocol_version="v1",
        audience="aegis-host-broker",
        key_id="ipc-client-test-key",
        tenant_id=tenant_id,
        request_id=request_id,
        proposal_id=uuid4(),
        action="agent.revoke",
        target_ref=target_ref,
        policy_version="policy-v1",
        nonce=uuid4(),
        issued_at=now,
        expires_at=now + timedelta(minutes=2),
        signature="A" * 43,
    )
    job = SandboxJobSpec(
        tenant_id=tenant_id,
        request_id=request_id,
        action="agent.revoke",
        target_ref=target_ref,
        policy_version="policy-v1",
        image_digest="sha256:" + "c" * 64,
        timeout_seconds=60,
        cpu_millis=500,
        memory_mb=256,
        disk_mb=128,
        network_egress="deny",
    )
    return BrokerJobRequest(
        envelope=envelope,
        job=job,
        idempotency_key=idempotency_key or uuid4(),
    )


def start_fake_broker(path: Path, respond):
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(path))
    listener.listen(1)
    failures = []

    def serve():
        try:
            connection, _ = listener.accept()
            with connection:
                header = connection.recv(4)
                assert len(header) == 4
                size = int.from_bytes(header, "big")
                body = bytearray()
                while len(body) < size:
                    body.extend(connection.recv(size - len(body)))
                request = decode_broker_request_frame(header + bytes(body))
                respond(connection, request)
        except Exception as exc:
            failures.append(exc)
        finally:
            listener.close()

    thread = Thread(target=serve, daemon=True)
    thread.start()
    return thread, failures


def start_silent_broker(path: Path):
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(path))
    listener.listen(1)
    observed = []

    def serve():
        connection, _ = listener.accept()
        with connection:
            observed.append(connection.recv(1))
        listener.close()

    thread = Thread(target=serve, daemon=True)
    thread.start()
    return thread, observed


def send_response(connection, payload):
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    connection.sendall(len(body).to_bytes(4, "big") + body)


def test_client_returns_strict_acceptance_receipt(db_session, tmp_path):
    tenant = Organization(name=f"ipc acknowledged tenant {uuid4()}")
    db_session.add(tenant)
    db_session.flush()
    request = make_request()
    request = request.model_copy(
        update={
            "envelope": request.envelope.model_copy(update={"tenant_id": tenant.id}),
            "job": request.job.model_copy(update={"tenant_id": tenant.id}),
        }
    )
    reservation = SqlBrokerJobStore(db_session).reserve(request)
    db_session.commit()
    factory = sessionmaker(bind=db_session.get_bind(), expire_on_commit=False)
    path = tmp_path / "broker.sock"

    def respond(connection, received):
        assert received == request
        send_response(
            connection,
            {
                "status": "accepted",
                "request_id": str(request.envelope.request_id),
                "job_id": str(reservation.job_id),
                "disposition": "created",
                "state": "accepted",
                "revision": 0,
            },
        )

    thread, failures = start_fake_broker(path, respond)
    result = submit_broker_request(
        request,
        socket_path=path,
        session_factory=factory,
        expected_broker_uid=os.getuid(),
    )
    thread.join(timeout=2)
    assert not thread.is_alive()
    assert not failures
    assert result.state == BrokerJobState.ACCEPTED
    assert result.revision == 0
    assert result.disposition == BrokerIPCDisposition.CREATED
    assert result.reconciled_after_lost_ack is False


def test_client_uses_durable_lookup_after_lost_ack(db_session, tmp_path):
    tenant = Organization(name=f"ipc client tenant {uuid4()}")
    db_session.add(tenant)
    db_session.flush()
    request = make_request()
    request = request.model_copy(
        update={
            "envelope": request.envelope.model_copy(update={"tenant_id": tenant.id}),
            "job": request.job.model_copy(update={"tenant_id": tenant.id}),
        }
    )
    reservation = SqlBrokerJobStore(db_session).reserve(request)
    db_session.commit()
    factory = sessionmaker(bind=db_session.get_bind(), expire_on_commit=False)
    path = tmp_path / "broker.sock"

    thread, failures = start_fake_broker(path, lambda _connection, _request: None)
    result = submit_broker_request(
        request,
        socket_path=path,
        session_factory=factory,
        expected_broker_uid=os.getuid(),
    )
    thread.join(timeout=2)
    assert not thread.is_alive()
    assert not failures
    assert result.job_id == reservation.job_id
    assert result.disposition == BrokerIPCDisposition.RECONCILED
    assert result.reconciled_after_lost_ack is True
    assert result.state == BrokerJobState.ACCEPTED


def test_client_rejects_acceptance_without_durable_database_record(db_session, tmp_path):
    request = make_request()
    path = tmp_path / "broker.sock"
    thread, failures = start_fake_broker(
        path,
        lambda connection, _request: send_response(
            connection,
            {
                "status": "accepted",
                "request_id": str(request.envelope.request_id),
                "job_id": str(uuid4()),
                "disposition": "created",
                "state": "accepted",
                "revision": 0,
            },
        ),
    )
    with pytest.raises(BrokerDeliveryUnknown, match="durable reconciliation is unavailable"):
        submit_broker_request(
            request,
            socket_path=path,
            session_factory=sessionmaker(
                bind=db_session.get_bind(), expire_on_commit=False
            ),
            expected_broker_uid=os.getuid(),
        )
    thread.join(timeout=2)
    assert not thread.is_alive()
    assert not failures


def test_client_does_not_assume_missing_record_means_safe_retry(db_session, tmp_path):
    request = make_request()
    path = tmp_path / "broker.sock"
    thread, failures = start_fake_broker(path, lambda _connection, _request: None)
    with pytest.raises(BrokerDeliveryUnknown, match="durable reconciliation is unavailable"):
        submit_broker_request(
            request,
            socket_path=path,
            session_factory=sessionmaker(bind=db_session.get_bind(), expire_on_commit=False),
            expected_broker_uid=os.getuid(),
        )
    thread.join(timeout=2)
    assert not thread.is_alive()
    assert not failures


def test_client_detects_idempotency_fingerprint_conflict(db_session, tmp_path):
    tenant = Organization(name=f"ipc conflict tenant {uuid4()}")
    db_session.add(tenant)
    db_session.flush()
    original = make_request()
    original = original.model_copy(
        update={
            "envelope": original.envelope.model_copy(update={"tenant_id": tenant.id}),
            "job": original.job.model_copy(update={"tenant_id": tenant.id}),
        }
    )
    SqlBrokerJobStore(db_session).reserve(original)
    db_session.commit()
    conflicting = original.model_copy(
        update={
            "envelope": original.envelope.model_copy(update={"policy_version": "policy-v2"}),
            "job": original.job.model_copy(update={"policy_version": "policy-v2"}),
        }
    )
    factory = sessionmaker(bind=db_session.get_bind(), expire_on_commit=False)
    path = tmp_path / "broker.sock"
    thread, failures = start_fake_broker(path, lambda _connection, _request: None)

    with pytest.raises(BrokerIdempotencyConflict, match="different request"):
        submit_broker_request(
            conflicting,
            socket_path=path,
            session_factory=factory,
            expected_broker_uid=os.getuid(),
        )
    thread.join(timeout=2)
    assert not thread.is_alive()
    assert not failures


def test_explicit_broker_rejection_requires_no_committed_record(db_session, tmp_path):
    request = make_request()
    path = tmp_path / "broker.sock"
    thread, failures = start_fake_broker(
        path,
        lambda connection, _request: send_response(
            connection, {"status": "rejected", "code": "request_not_admitted"}
        ),
    )
    with pytest.raises(BrokerIPCRejected) as rejected:
        submit_broker_request(
            request,
            socket_path=path,
            session_factory=sessionmaker(
                bind=db_session.get_bind(), expire_on_commit=False
            ),
            expected_broker_uid=os.getuid(),
        )
    assert rejected.value.code == "request_not_admitted"
    thread.join(timeout=2)
    assert not thread.is_alive()
    assert not failures


def test_rejection_after_committed_reservation_is_reconciled(db_session, tmp_path):
    tenant = Organization(name=f"ipc ambiguous commit tenant {uuid4()}")
    db_session.add(tenant)
    db_session.flush()
    request = make_request()
    request = request.model_copy(
        update={
            "envelope": request.envelope.model_copy(update={"tenant_id": tenant.id}),
            "job": request.job.model_copy(update={"tenant_id": tenant.id}),
        }
    )
    reservation = SqlBrokerJobStore(db_session).reserve(request)
    db_session.commit()
    factory = sessionmaker(bind=db_session.get_bind(), expire_on_commit=False)
    path = tmp_path / "broker.sock"
    thread, failures = start_fake_broker(
        path,
        lambda connection, _request: send_response(
            connection, {"status": "rejected", "code": "request_not_admitted"}
        ),
    )

    result = submit_broker_request(
        request,
        socket_path=path,
        session_factory=factory,
        expected_broker_uid=os.getuid(),
    )
    thread.join(timeout=2)
    assert not thread.is_alive()
    assert not failures
    assert result.job_id == reservation.job_id
    assert result.disposition == BrokerIPCDisposition.RECONCILED
    assert result.reconciled_after_lost_ack is True


def test_connect_failure_is_not_misreported_as_uncertain_delivery(tmp_path):
    request = make_request()
    with pytest.raises(BrokerIPCTransportError, match="before request delivery"):
        submit_broker_request(
            request,
            socket_path=tmp_path / "missing.sock",
            session_factory=lambda: pytest.fail("connect failure must not query database"),
            expected_broker_uid=os.getuid(),
        )


def test_client_authenticates_broker_peer_before_sending_request(tmp_path):
    request = make_request()
    path = tmp_path / "broker.sock"
    thread, observed = start_silent_broker(path)
    with pytest.raises(BrokerIPCTransportError, match="not the trusted broker"):
        submit_broker_request(
            request,
            socket_path=path,
            session_factory=lambda: pytest.fail("unauthenticated server must not query DB"),
            expected_broker_uid=os.getuid() + 1,
        )
    thread.join(timeout=2)
    assert not thread.is_alive()
    assert observed == [b""]
