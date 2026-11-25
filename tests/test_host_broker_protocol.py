"""Tests for non-privileged host-broker protocol contracts."""
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from pydantic import ValidationError

from aegis_cloud.host_broker_protocol import (
    BrokerAuthorizationEnvelope,
    BrokerJobRequest,
    BrokerProtocolError,
    canonical_authorization_payload,
    validate_broker_request,
)
from aegis_cloud.sandbox_runtime import SandboxJobSpec


class AcceptVerifier:
    def verify(self, key_id: str, message: bytes, signature: str) -> bool:
        return key_id == "test-key" and signature == "A" * 43 and bool(message)


class RejectVerifier:
    def verify(self, key_id: str, message: bytes, signature: str) -> bool:
        return False


class MemoryReplayStore:
    def __init__(self):
        self.used = set()

    def consume(self, *, key_id, nonce, expires_at):
        identity = (key_id, nonce)
        if identity in self.used:
            return False
        self.used.add(identity)
        return True


def make_request(**claim_overrides):
    now = datetime(2026, 11, 25, 17, 0, tzinfo=UTC)
    tenant_id, request_id, target_ref = uuid4(), uuid4(), uuid4()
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
    )
    claims = {
        "protocol_version": "v1",
        "audience": "aegis-host-broker",
        "key_id": "test-key",
        "tenant_id": tenant_id,
        "request_id": request_id,
        "proposal_id": uuid4(),
        "action": "agent.revoke",
        "target_ref": target_ref,
        "policy_version": "policy-v1",
        "nonce": uuid4(),
        "issued_at": now - timedelta(seconds=5),
        "expires_at": now + timedelta(minutes=2),
        "signature": "A" * 43,
    }
    claims.update(claim_overrides)
    return BrokerJobRequest(
        envelope=BrokerAuthorizationEnvelope(**claims),
        job=job,
        idempotency_key=uuid4(),
    ), now


def test_valid_request_passes_signature_and_replay_checks():
    request, now = make_request()
    fingerprint = validate_broker_request(
        request,
        verifier=AcceptVerifier(),
        replay_store=MemoryReplayStore(),
        expected_audience="aegis-host-broker",
        now=now,
    )
    assert len(fingerprint) == 64


def test_replay_is_rejected():
    request, now = make_request()
    replay_store = MemoryReplayStore()
    kwargs = dict(
        verifier=AcceptVerifier(),
        replay_store=replay_store,
        expected_audience="aegis-host-broker",
        now=now,
    )
    validate_broker_request(request, **kwargs)
    with pytest.raises(BrokerProtocolError, match="already been used"):
        validate_broker_request(request, **kwargs)


def test_invalid_signature_is_rejected_before_nonce_consumption():
    request, now = make_request()
    replay_store = MemoryReplayStore()
    kwargs = dict(
        verifier=RejectVerifier(),
        replay_store=replay_store,
        expected_audience="aegis-host-broker",
        now=now,
    )
    with pytest.raises(BrokerProtocolError, match="signature"):
        validate_broker_request(request, **kwargs)
    assert replay_store.used == set()


@pytest.mark.parametrize(
    ("override", "message"),
    [
        ({"audience": "other-service"}, "audience"),
        ({"tenant_id": uuid4()}, "tenant binding"),
        ({"request_id": uuid4()}, "request binding"),
        ({"action": "shell.execute"}, "action binding"),
        ({"target_ref": uuid4()}, "target binding"),
        ({"policy_version": "other-policy"}, "policy version"),
        (
            {
                "issued_at": datetime(2026, 11, 25, 18, 0, tzinfo=UTC),
                "expires_at": datetime(2026, 11, 25, 18, 2, tzinfo=UTC),
            },
            "not yet valid",
        ),
        (
            {
                "issued_at": datetime(2026, 11, 25, 15, 58, tzinfo=UTC),
                "expires_at": datetime(2026, 11, 25, 16, 0, tzinfo=UTC),
            },
            "expired",
        ),
    ],
)
def test_claim_mismatch_or_invalid_time_is_rejected(override, message):
    request, now = make_request(**override)
    with pytest.raises(BrokerProtocolError, match=message):
        validate_broker_request(
            request,
            verifier=AcceptVerifier(),
            replay_store=MemoryReplayStore(),
            expected_audience="aegis-host-broker",
            now=now,
        )


def test_excessive_authorization_lifetime_is_rejected():
    now = datetime(2026, 11, 25, 17, 0, tzinfo=UTC)
    request, _ = make_request(
        issued_at=now - timedelta(minutes=1),
        expires_at=now + timedelta(minutes=10),
    )
    with pytest.raises(BrokerProtocolError, match="lifetime"):
        validate_broker_request(
            request,
            verifier=AcceptVerifier(),
            replay_store=MemoryReplayStore(),
            expected_audience="aegis-host-broker",
            now=now,
        )


def test_unknown_fields_and_malformed_signature_are_rejected():
    request, _ = make_request()
    claims = request.envelope.model_dump()
    claims["shell"] = "true"
    with pytest.raises(ValidationError):
        BrokerAuthorizationEnvelope(**claims)
    claims = request.envelope.model_dump()
    claims["signature"] = "not-a-signature"
    with pytest.raises(ValidationError):
        BrokerAuthorizationEnvelope(**claims)


def test_canonical_payload_is_stable_and_excludes_signature():
    request, _ = make_request()
    envelope = request.envelope
    assert canonical_authorization_payload(envelope) == canonical_authorization_payload(
        envelope.model_copy(update={"signature": "B" * 43})
    )


def test_naive_validation_clock_is_rejected():
    request, _ = make_request()
    with pytest.raises(BrokerProtocolError, match="timezone-aware"):
        validate_broker_request(
            request,
            verifier=AcceptVerifier(),
            replay_store=MemoryReplayStore(),
            expected_audience="aegis-host-broker",
            now=datetime(2026, 11, 25, 17, 0),
        )
