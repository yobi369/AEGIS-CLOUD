"""End-to-end tests for broker IPC admission, commit and lost-ack recovery."""

import os
import socket
import time
from datetime import UTC, datetime, timedelta
from threading import Event, Thread
from uuid import uuid4

import pytest
from sqlalchemy.orm import Session, sessionmaker

from aegis_cloud.broker_job_state import BrokerJobState
from aegis_cloud.host_broker_protocol import BrokerAuthorizationEnvelope, BrokerJobRequest
from aegis_cloud.linux_broker_ipc_client import (
    BrokerIPCDisposition,
    submit_broker_request,
)
from aegis_cloud.linux_broker_service import (
    LinuxBrokerServiceConfig,
    run_linux_broker_service,
)
from aegis_cloud.models import Organization
from aegis_cloud.sandbox_runtime import SandboxJobSpec
from aegis_cloud.sql_broker_job_store import SqlBrokerJobStore


def make_request(tenant_id):
    request_id, target_ref = uuid4(), uuid4()
    now = datetime.now(UTC)
    envelope = BrokerAuthorizationEnvelope(
        protocol_version="v1",
        audience="aegis-host-broker",
        key_id="e2e-test-key",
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
        image_digest="sha256:" + "d" * 64,
        timeout_seconds=60,
        cpu_millis=500,
        memory_mb=256,
        disk_mb=128,
        network_egress="deny",
    )
    return BrokerJobRequest(
        envelope=envelope,
        job=job,
        idempotency_key=uuid4(),
    )


def run_service_for_request(
    monkeypatch, tmp_path, engine, request, *, lose_ack=False, ambiguous_commit=False
):
    import aegis_cloud.linux_broker_ipc_server as server_module

    factory_class = Session
    if ambiguous_commit:
        class CommitThenRaiseSession(Session):
            def commit(self):
                super().commit()
                if not self.info.get("commit_ack_lost"):
                    self.info["commit_ack_lost"] = True
                    raise RuntimeError("simulated lost database commit acknowledgement")

        factory_class = CommitThenRaiseSession

    factory = sessionmaker(
        bind=engine,
        class_=factory_class,
        autoflush=False,
        expire_on_commit=False,
    )

    def reserve(request_arg, *, session, expected_audience, **_dependencies):
        assert expected_audience == "aegis-host-broker"
        return SqlBrokerJobStore(session).reserve(request_arg)

    monkeypatch.setattr(server_module, "admit_broker_request", reserve)
    if lose_ack:
        send_response = server_module._send_response

        def drop_acceptance(connection, payload):
            if payload.get("status") == "accepted":
                raise BrokenPipeError("simulated lost acknowledgement")
            send_response(connection, payload)

        monkeypatch.setattr(server_module, "_send_response", drop_acceptance)

    socket_path = tmp_path / "broker.sock"
    stop_event = Event()
    config = LinuxBrokerServiceConfig(
        socket_path=socket_path,
        expected_uid=os.getuid(),
        max_workers=2,
        accept_poll_seconds=0.05,
        client_timeout_seconds=1,
    )
    service_results = []
    service_errors = []

    def serve():
        try:
            service_results.append(
                run_linux_broker_service(
                    config=config,
                    stop_event=stop_event,
                    session_factory=factory,
                    admission_dependencies=lambda _session: {},
                )
            )
        except Exception as exc:
            service_errors.append(exc)

    thread = Thread(target=serve, daemon=True)
    thread.start()
    readiness_connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        deadline = time.monotonic() + 4
        while True:
            if not thread.is_alive():
                raise AssertionError("broker service exited before becoming ready")
            try:
                readiness_connection.connect(str(socket_path))
                break
            except (ConnectionRefusedError, FileNotFoundError):
                if time.monotonic() >= deadline:
                    raise AssertionError("broker service did not begin listening") from None
                time.sleep(0.01)
    finally:
        readiness_connection.close()
    try:
        result = submit_broker_request(
            request,
            socket_path=socket_path,
            session_factory=factory,
            expected_broker_uid=os.getuid(),
            timeout_seconds=2,
        )
    finally:
        stop_event.set()
        thread.join(timeout=4)
    assert not thread.is_alive(), "broker service did not stop"
    assert not service_errors
    assert len(service_results) == 1
    return result


@pytest.mark.parametrize("failure_mode", ["normal", "lost_ack", "ambiguous_commit"])
def test_real_broker_service_reconciles_committed_request_after_uncertain_outcome(
    monkeypatch, tmp_path, db_session, failure_mode
):
    engine = db_session.get_bind()
    if engine.dialect.name != "postgresql":
        pytest.skip("end-to-end concurrent IPC test requires PostgreSQL")

    tenant = Organization(name=f"broker IPC E2E {uuid4()}")
    db_session.add(tenant)
    db_session.commit()
    request = make_request(tenant.id)

    result = run_service_for_request(
        monkeypatch,
        tmp_path,
        engine,
        request,
        lose_ack=failure_mode == "lost_ack",
        ambiguous_commit=failure_mode == "ambiguous_commit",
    )

    assert result.request_id == request.envelope.request_id
    assert result.idempotency_key == request.idempotency_key
    assert result.state == BrokerJobState.ACCEPTED
    expected_disposition = (
        BrokerIPCDisposition.CREATED
        if failure_mode == "normal"
        else BrokerIPCDisposition.RECONCILED
    )
    assert result.disposition == expected_disposition
    assert result.reconciled_after_lost_ack is (failure_mode != "normal")

    with sessionmaker(bind=engine)() as verify_session:
        record = SqlBrokerJobStore(verify_session).get_by_idempotency_key(
            tenant_id=tenant.id,
            idempotency_key=request.idempotency_key,
        )
    assert record is not None
    assert record.request_fingerprint
