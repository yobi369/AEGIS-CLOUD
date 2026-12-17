"""Tests for the Linux broker IPC socket adapter."""

import json
import os
import socket
import tempfile
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest

from aegis_cloud.broker_ipc_protocol import (
    BrokerIPCProtocolError,
    encode_broker_request_frame,
)
from aegis_cloud.host_broker_protocol import BrokerAuthorizationEnvelope, BrokerJobRequest
from aegis_cloud.linux_broker_ipc_server import (
    handle_linux_broker_connection,
    open_linux_broker_listener,
    serve_linux_broker_once,
)
from aegis_cloud.sandbox_runtime import SandboxJobSpec


def make_request():
    from datetime import UTC, datetime, timedelta

    tenant_id, request_id, target_ref = uuid4(), uuid4(), uuid4()
    now = datetime.now(UTC)
    envelope = BrokerAuthorizationEnvelope(
        protocol_version="v1",
        audience="aegis-host-broker",
        key_id="ipc-server-test-key",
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
        image_digest="sha256:" + "b" * 64,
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


class FakeSession:
    def __init__(self, *, fail_commit=False):
        self.committed = False
        self.rolled_back = False
        self.closed = False
        self.fail_commit = fail_commit

    def commit(self):
        if self.fail_commit:
            raise RuntimeError("database commit failed")
        self.committed = True

    def rollback(self):
        self.rolled_back = True

    def close(self):
        self.closed = True


def response_from(connection):
    header = connection.recv(4)
    assert len(header) == 4
    size = int.from_bytes(header, "big")
    body = bytearray()
    while len(body) < size:
        body.extend(connection.recv(size - len(body)))
    return json.loads(body)


def test_handler_authenticates_peer_commits_reservation_before_ack(monkeypatch):
    import aegis_cloud.linux_broker_ipc_server as server_module

    request = make_request()
    client, server = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    session = FakeSession()
    reservation = SimpleNamespace(
        job_id=uuid4(),
        disposition=SimpleNamespace(value="created"),
        state=SimpleNamespace(value="accepted"),
        revision=0,
    )
    observed = {}

    def fake_admit(received, *, session, expected_audience, **dependencies):
        observed["request"] = received
        observed["session"] = session
        observed["audience"] = expected_audience
        observed["dependencies"] = dependencies
        return reservation

    monkeypatch.setattr(server_module, "admit_broker_request", fake_admit)
    client.sendall(encode_broker_request_frame(request))
    try:
        accepted = handle_linux_broker_connection(
            server,
            expected_uid=os.getuid(),
            allowed_gids={os.getgid()},
            session_factory=lambda: session,
            admission_dependencies=lambda db: {
                "signature_verifier": object(),
                "replay_store": object(),
                "proposal_verifier": object(),
            },
            expected_audience="aegis-host-broker",
        )
        reply = response_from(client)
        assert accepted is True
        assert session.committed is True
        assert session.rolled_back is False
        assert session.closed is True
        assert observed["request"] == request
        assert observed["session"] is session
        assert observed["audience"] == "aegis-host-broker"
        assert reply == {
            "status": "accepted",
            "request_id": str(request.envelope.request_id),
            "job_id": str(reservation.job_id),
            "disposition": "created",
            "state": "accepted",
            "revision": 0,
        }
    finally:
        client.close()
        server.close()


def test_handler_rolls_back_and_never_acknowledges_failed_commit(monkeypatch):
    import aegis_cloud.linux_broker_ipc_server as server_module

    client, server = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    session = FakeSession(fail_commit=True)
    reservation = SimpleNamespace(
        job_id=uuid4(),
        disposition=SimpleNamespace(value="created"),
        state=SimpleNamespace(value="accepted"),
        revision=0,
    )
    monkeypatch.setattr(
        server_module, "admit_broker_request", lambda *args, **kwargs: reservation
    )
    client.sendall(encode_broker_request_frame(make_request()))
    try:
        accepted = handle_linux_broker_connection(
            server,
            expected_uid=os.getuid(),
            allowed_gids={os.getgid()},
            session_factory=lambda: session,
            admission_dependencies=lambda db: {},
            expected_audience="aegis-host-broker",
        )
        reply = response_from(client)
        assert accepted is False
        assert session.committed is False
        assert session.rolled_back is True
        assert session.closed is True
        assert reply == {
            "status": "rejected",
            "code": "request_not_admitted",
        }
    finally:
        client.close()
        server.close()


def test_handler_rejects_unauthorized_peer_without_reading_or_replying():
    client, server = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(0.1)
    try:
        accepted = handle_linux_broker_connection(
            server,
            expected_uid=os.getuid() + 1,
            allowed_gids=None,
            session_factory=lambda: pytest.fail("unauthorized peer reached database"),
            admission_dependencies=lambda db: {},
            expected_audience="aegis-host-broker",
        )
        assert accepted is False
        with pytest.raises(TimeoutError):
            client.recv(1)
    finally:
        client.close()
        server.close()


def test_handler_rejects_invalid_frame_without_opening_database():
    client, server = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    client.sendall(b"\x00\x00\x00\x00")
    try:
        accepted = handle_linux_broker_connection(
            server,
            expected_uid=os.getuid(),
            allowed_gids={os.getgid()},
            session_factory=lambda: pytest.fail("invalid frame reached database"),
            admission_dependencies=lambda db: {},
            expected_audience="aegis-host-broker",
        )
        assert accepted is False
        assert response_from(client) == {
            "status": "rejected",
            "code": "request_not_admitted",
        }
    finally:
        client.close()
        server.close()


@pytest.mark.skipif(os.name != "posix", reason="Unix-domain sockets require POSIX")
def test_listener_uses_restricted_mode_and_removes_only_its_socket():
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "broker.sock"
        with open_linux_broker_listener(path) as listener:
            assert listener.family == socket.AF_UNIX
            assert listener.type & socket.SOCK_STREAM == socket.SOCK_STREAM
            assert path.exists()
            assert path.stat().st_mode & 0o777 == 0o660
        assert not path.exists()


def test_listener_refuses_to_unlink_or_replace_an_existing_path():
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "already-there"
        path.write_text("keep", encoding="utf-8")
        with pytest.raises(BrokerIPCProtocolError, match="already exists"):
            with open_linux_broker_listener(path):
                pytest.fail("existing path must not be replaced")
        assert path.read_text(encoding="utf-8") == "keep"


def test_serve_once_requires_unix_stream_listener():
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        with pytest.raises(BrokerIPCProtocolError, match="Unix stream"):
            serve_linux_broker_once(
                listener,
                expected_uid=os.getuid(),
                allowed_gids=None,
                session_factory=lambda: pytest.fail("invalid listener accepted work"),
                admission_dependencies=lambda db: {},
                expected_audience="aegis-host-broker",
            )
    finally:
        listener.close()


def test_lost_acknowledgement_does_not_claim_reservation_was_rolled_back(monkeypatch):
    import aegis_cloud.linux_broker_ipc_server as server_module

    request = make_request()
    client, server = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    session = FakeSession()
    reservation = SimpleNamespace(
        job_id=uuid4(),
        disposition=SimpleNamespace(value="created"),
        state=SimpleNamespace(value="accepted"),
        revision=0,
    )
    monkeypatch.setattr(
        server_module, "admit_broker_request", lambda *args, **kwargs: reservation
    )
    client.sendall(encode_broker_request_frame(request))
    client.close()
    try:
        accepted = handle_linux_broker_connection(
            server,
            expected_uid=os.getuid(),
            allowed_gids={os.getgid()},
            session_factory=lambda: session,
            admission_dependencies=lambda db: {},
            expected_audience="aegis-host-broker",
        )
        assert accepted is False
        assert session.committed is True
        assert session.rolled_back is False
        assert session.closed is True
    finally:
        server.close()
