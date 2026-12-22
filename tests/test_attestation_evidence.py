import base64
import json
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from aegis_cloud.attestation_challenges import issue_attestation_challenge
from aegis_cloud.attestation_evidence import (
    SOFTWARE_TEST_PROFILE,
    AttestationVerificationError,
    verify_software_test_attestation,
)
from aegis_cloud.models import Organization
from aegis_cloud.security import issue_agent_token

_DOMAIN = b"AEGIS-ATTESTATION-TEST-V1\n"


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _setup(db_session, name="evidence-agent"):
    organization = Organization(name=f"org-{name}")
    db_session.add(organization)
    db_session.flush()
    agent, _ = issue_agent_token(
        db_session, organization_id=organization.id, name=name
    )
    challenge_id, challenge, _ = issue_attestation_challenge(
        db_session, agent_id=agent.id, purpose="device_enrollment"
    )
    root = Ed25519PrivateKey.generate()
    root_public = root.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    device_key = Ed25519PrivateKey.generate().public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    evidence = {
        "profile": SOFTWARE_TEST_PROFILE,
        "root_id": "test-root-1",
        "challenge_id": str(challenge_id),
        "challenge": challenge,
        "agent_id": str(agent.id),
        "purpose": "device_enrollment",
        "issued_at": int(datetime.now(UTC).timestamp()),
        "nonce": _b64(uuid4().bytes + uuid4().bytes),
        "signing_key_algorithm": "ed25519",
        "signing_public_key": _b64(device_key),
        "subject": "test-device-01",
    }
    evidence["signature"] = _b64(
        root.sign(
            _DOMAIN
            + json.dumps(
                evidence, sort_keys=True, separators=(",", ":"), ensure_ascii=True
            ).encode("ascii")
        )
    )
    return agent, evidence, {"test-root-1": root_public}


def test_valid_test_profile_verifies_and_consumes_challenge(db_session):
    agent, evidence, roots = _setup(db_session)
    verified = verify_software_test_attestation(
        db_session,
        authenticated_agent_id=agent.id,
        evidence=evidence,
        trusted_roots=roots,
        allow_software_test_profile=True,
    )
    assert verified.agent_id == agent.id
    assert verified.root_id == "test-root-1"
    assert verified.signing_key_algorithm == "ed25519"
    assert len(verified.evidence_digest) == 64

    with pytest.raises(AttestationVerificationError, match="challenge_invalid"):
        verify_software_test_attestation(
            db_session,
            authenticated_agent_id=agent.id,
            evidence=evidence,
            trusted_roots=roots,
            allow_software_test_profile=True,
        )


def test_profile_is_disabled_by_default(db_session):
    agent, evidence, roots = _setup(db_session)
    with pytest.raises(AttestationVerificationError, match="test_profile_disabled"):
        verify_software_test_attestation(
            db_session,
            authenticated_agent_id=agent.id,
            evidence=evidence,
            trusted_roots=roots,
        )


@pytest.mark.parametrize(
    ("mutation", "expected"),
    [
        (lambda e: e.update(profile="tpm2-quote"), "unsupported_profile"),
        (lambda e: e.update(agent_id=str(uuid4())), "agent_binding_mismatch"),
        (lambda e: e.update(purpose="signing_key_rotation"), "invalid_evidence_signature"),
        (lambda e: e.update(subject="tampered"), "invalid_evidence_signature"),
        (lambda e: e.update(nonce="bad"), "invalid_nonce"),
        (lambda e: e.update(signing_key_algorithm="rsa"), "unsupported_signing_algorithm"),
    ],
)
def test_tampered_or_unsupported_evidence_fails_closed(db_session, mutation, expected):
    agent, evidence, roots = _setup(db_session)
    mutation(evidence)
    with pytest.raises(AttestationVerificationError, match=expected):
        verify_software_test_attestation(
            db_session,
            authenticated_agent_id=agent.id,
            evidence=evidence,
            trusted_roots=roots,
            allow_software_test_profile=True,
        )


def test_untrusted_and_revoked_roots_fail_closed(db_session):
    agent, evidence, roots = _setup(db_session)
    with pytest.raises(AttestationVerificationError, match="untrusted_root"):
        verify_software_test_attestation(
            db_session,
            authenticated_agent_id=agent.id,
            evidence=evidence,
            trusted_roots={},
            allow_software_test_profile=True,
        )
    with pytest.raises(AttestationVerificationError, match="revoked_trust_root"):
        verify_software_test_attestation(
            db_session,
            authenticated_agent_id=agent.id,
            evidence=evidence,
            trusted_roots=roots,
            revoked_root_ids=frozenset({"test-root-1"}),
            allow_software_test_profile=True,
        )


def test_stale_evidence_and_invalid_signature_fail_closed(db_session):
    agent, evidence, roots = _setup(db_session)
    evidence["issued_at"] = int((datetime.now(UTC) - timedelta(minutes=5)).timestamp())
    with pytest.raises(AttestationVerificationError, match="stale_evidence"):
        verify_software_test_attestation(
            db_session,
            authenticated_agent_id=agent.id,
            evidence=evidence,
            trusted_roots=roots,
            allow_software_test_profile=True,
        )

    agent, evidence, roots = _setup(db_session, "bad-signature-agent")
    evidence["signature"] = _b64(b"\x00" * 64)
    with pytest.raises(AttestationVerificationError, match="invalid_evidence_signature"):
        verify_software_test_attestation(
            db_session,
            authenticated_agent_id=agent.id,
            evidence=evidence,
            trusted_roots=roots,
            allow_software_test_profile=True,
        )
