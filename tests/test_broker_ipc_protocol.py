"""Tests for bounded broker IPC framing and peer credential policy."""

import os
import socket
import sys
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from pydantic import ValidationError

from aegis_cloud.broker_ipc_protocol import (
    MAX_BROKER_FRAME_BYTES,
    BrokerIPCProtocolError,
    BrokerPeerCredentials,
    decode_broker_request_frame,
    encode_broker_request_frame,
    validate_broker_peer,
)
from aegis_cloud.host_broker_protocol import BrokerAuthorizationEnvelope, BrokerJobRequest
from aegis_cloud.linux_broker_peer_credentials import read_linux_unix_peer_credentials
from aegis_cloud.sandbox_runtime import SandboxJobSpec


def make_request():
    tenant_id, request_id, target_ref = uuid4(), uuid4(), uuid4()
    now = datetime.now(UTC)
    envelope = BrokerAuthorizationEnvelope(
        protocol_version="v1",
        audience="aegis-host-broker",
        key_id="ipc-test-key",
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
        image_digest="sha256:" + "a" * 64,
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


def frame_payload(payload: bytes) -> bytes:
    return len(payload).to_bytes(4, "big") + payload


def test_broker_ipc_frame_round_trip_preserves_typed_request():
    request = make_request()
    frame = encode_broker_request_frame(request)
    assert int.from_bytes(frame[:4], "big") == len(frame) - 4
    assert decode_broker_request_frame(frame) == request


@pytest.mark.parametrize(
    ("frame", "message"),
    [
        (b"\x00\x00", "header is truncated"),
        (b"\x00\x00\x00\x00", "length is invalid"),
        ((MAX_BROKER_FRAME_BYTES + 1).to_bytes(4, "big"), "length is invalid"),
        (frame_payload(b"{}") + b"extra", "does not match"),
        (frame_payload(b"not-json"), "not valid JSON"),
        (frame_payload(b"\xff"), "not valid UTF-8"),
        (frame_payload(b'{"x":1,"x":2}'), "duplicate object keys"),
        (frame_payload(b'{"x":NaN}'), "non-finite"),
        (frame_payload(b"[]"), "must be a JSON object"),
    ],
)
def test_broker_ipc_rejects_malformed_or_ambiguous_frames(frame, message):
    with pytest.raises(BrokerIPCProtocolError, match=message):
        decode_broker_request_frame(frame)


def test_broker_ipc_rejects_unknown_request_fields():
    request = make_request()
    payload = request.model_dump(mode="json")
    payload["shell"] = "not allowed"
    import json

    frame = frame_payload(json.dumps(payload).encode())
    with pytest.raises(BrokerIPCProtocolError, match="schema is invalid"):
        decode_broker_request_frame(frame)


def test_broker_peer_requires_exact_uid_and_optional_group_allowlist():
    credentials = BrokerPeerCredentials(uid=1001, gid=2001, pid=321)
    validate_broker_peer(
        credentials, expected_uid=1001, allowed_gids={2001, 2002}
    )

    with pytest.raises(BrokerIPCProtocolError, match="UID"):
        validate_broker_peer(credentials, expected_uid=1002)
    with pytest.raises(BrokerIPCProtocolError, match="GID"):
        validate_broker_peer(
            credentials, expected_uid=1001, allowed_gids={2002}
        )
    with pytest.raises(BrokerIPCProtocolError, match="expected"):
        validate_broker_peer(credentials, expected_uid=True)


def test_broker_peer_credentials_reject_boolean_or_negative_ids():
    with pytest.raises(ValidationError):
        BrokerPeerCredentials(uid=True, gid=1, pid=2)
    with pytest.raises(ValidationError):
        BrokerPeerCredentials(uid=1, gid=-1, pid=2)
    with pytest.raises(ValidationError):
        BrokerPeerCredentials(uid=1, gid=2, pid=0)



@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux SO_PEERCRED required")
def test_linux_peer_credentials_are_read_from_kernel_unix_socket():
    client, server = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        credentials = read_linux_unix_peer_credentials(client)
        assert credentials.pid > 0
        assert credentials.uid == os.getuid()
        assert credentials.gid == os.getgid()
    finally:
        client.close()
        server.close()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux SO_PEERCRED required")
def test_linux_peer_credentials_reject_non_unix_socket():
    connection = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        with pytest.raises(BrokerIPCProtocolError, match="Unix socket"):
            read_linux_unix_peer_credentials(connection)
    finally:
        connection.close()
