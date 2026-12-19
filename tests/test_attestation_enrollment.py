import base64
import json
import threading
from datetime import UTC, datetime
from uuid import UUID, uuid4

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from aegis_cloud.attestation_challenges import issue_attestation_challenge
from aegis_cloud.attestation_enrollment import (
    AttestedEnrollmentError,
    enroll_attested_signing_key,
)
from aegis_cloud.attestation_evidence import SOFTWARE_TEST_PROFILE
from aegis_cloud.attestation_models import AttestationChallenge
from aegis_cloud.models import AuditRecord, Organization
from aegis_cloud.security import issue_agent_token

_DOMAIN = b"AEGIS-ATTESTATION-TEST-V1\n"


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _fixture(db_session, *, purpose="device_enrollment", existing_key=False):
    organization = Organization(name=f"enrollment-{uuid4()}")
    db_session.add(organization)
    db_session.flush()
    agent, _ = issue_agent_token(
        db_session, organization_id=organization.id, name="attested-agent"
    )
    if existing_key:
        agent.signing_key_id = uuid4()
        agent.signing_public_key = _b64(
            Ed25519PrivateKey.generate().public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        )
        agent.signing_key_algorithm = "ed25519"
    challenge_id, challenge, _ = issue_attestation_challenge(
        db_session, agent_id=agent.id, purpose=purpose
    )
    root = Ed25519PrivateKey.generate()
    root_public = root.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    device_public = Ed25519PrivateKey.generate().public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    evidence = {
        "profile": SOFTWARE_TEST_PROFILE,
        "root_id": "test-root",
        "challenge_id": str(challenge_id),
        "challenge": challenge,
        "agent_id": str(agent.id),
        "purpose": purpose,
        "issued_at": int(datetime.now(UTC).timestamp()),
        "nonce": _b64(uuid4().bytes + uuid4().bytes),
        "signing_key_algorithm": "ed25519",
        "signing_public_key": _b64(device_public),
        "subject": "test-device",
    }
    evidence["signature"] = _b64(
        root.sign(
            _DOMAIN
            + json.dumps(
                evidence, sort_keys=True, separators=(",", ":"), ensure_ascii=True
            ).encode("ascii")
        )
    )
    return organization, agent, evidence, {"test-root": root_public}


def test_enrollment_registers_key_consumes_challenge_and_audits_atomically(db_session):
    organization, agent, evidence, roots = _fixture(db_session)
    result = enroll_attested_signing_key(
        db_session,
        authenticated_agent_id=agent.id,
        organization_id=organization.id,
        evidence=evidence,
        trusted_roots=roots,
        allow_software_test_profile=True,
    )
    assert result.agent_id == agent.id
    assert result.algorithm == "ed25519"
    assert agent.signing_key_id == result.key_id
    assert agent.signing_public_key == evidence["signing_public_key"]
    assert agent.signing_key_algorithm == "ed25519"
    challenge = db_session.get(AttestationChallenge, UUID(evidence["challenge_id"]))
    assert challenge.consumed_at is not None
    audit = db_session.scalar(
        select(AuditRecord).where(
            AuditRecord.target_id == result.key_id,
            AuditRecord.action == "attestation.signing_key.enrolled",
        )
    )
    assert audit is not None
    assert audit.details["evidence_digest"] == result.evidence_digest
    db_session.commit()


def test_enrollment_rejects_reenrollment_without_consuming_challenge(db_session):
    organization, agent, evidence, roots = _fixture(db_session, existing_key=True)
    db_session.commit()  # Persist the fixture so rollback isolates enrollment changes.
    with pytest.raises(AttestedEnrollmentError, match="already_enrolled"):
        enroll_attested_signing_key(
            db_session,
            authenticated_agent_id=agent.id,
            organization_id=organization.id,
            evidence=evidence,
            trusted_roots=roots,
            allow_software_test_profile=True,
        )
    db_session.rollback()
    challenge = db_session.get(AttestationChallenge, UUID(evidence["challenge_id"]))
    assert challenge.consumed_at is None


def test_rotation_requires_existing_key_and_replaces_it(db_session):
    organization, agent, evidence, roots = _fixture(
        db_session, purpose="signing_key_rotation", existing_key=True
    )
    previous_key_id = agent.signing_key_id
    result = enroll_attested_signing_key(
        db_session,
        authenticated_agent_id=agent.id,
        organization_id=organization.id,
        evidence=evidence,
        trusted_roots=roots,
        allow_software_test_profile=True,
    )
    assert result.purpose == "signing_key_rotation"
    assert agent.signing_key_id != previous_key_id
    assert db_session.scalar(
        select(AuditRecord).where(
            AuditRecord.target_id == result.key_id,
            AuditRecord.action == "attestation.signing_key.rotated",
        )
    ) is not None


def test_enrollment_never_enables_test_profile_implicitly(db_session):
    organization, agent, evidence, roots = _fixture(db_session)
    with pytest.raises(ValueError, match="test_profile_disabled"):
        enroll_attested_signing_key(
            db_session,
            authenticated_agent_id=agent.id,
            organization_id=organization.id,
            evidence=evidence,
            trusted_roots=roots,
        )
    db_session.rollback()
    assert agent.signing_key_id is None



def test_wrong_organization_is_rejected_before_challenge_consumption(db_session):
    organization, agent, evidence, roots = _fixture(db_session)
    with pytest.raises(AttestedEnrollmentError, match="agent_unavailable"):
        enroll_attested_signing_key(
            db_session,
            authenticated_agent_id=agent.id,
            organization_id=uuid4(),
            evidence=evidence,
            trusted_roots=roots,
            allow_software_test_profile=True,
        )
    challenge = db_session.get(AttestationChallenge, UUID(evidence["challenge_id"]))
    assert challenge.consumed_at is None
    assert agent.signing_key_id is None


def test_revoked_agent_is_rejected_before_challenge_consumption(db_session):
    organization, agent, evidence, roots = _fixture(db_session)
    agent.revoked_at = datetime.now(UTC)
    db_session.flush()
    with pytest.raises(AttestedEnrollmentError, match="agent_unavailable"):
        enroll_attested_signing_key(
            db_session,
            authenticated_agent_id=agent.id,
            organization_id=organization.id,
            evidence=evidence,
            trusted_roots=roots,
            allow_software_test_profile=True,
        )
    challenge = db_session.get(AttestationChallenge, UUID(evidence["challenge_id"]))
    assert challenge.consumed_at is None
    assert agent.signing_key_id is None


def test_transaction_rollback_reverts_challenge_key_and_audit_together(db_session):
    organization, agent, evidence, roots = _fixture(db_session)
    agent_id = agent.id
    challenge_id = UUID(evidence["challenge_id"])
    db_session.commit()

    result = enroll_attested_signing_key(
        db_session,
        authenticated_agent_id=agent_id,
        organization_id=organization.id,
        evidence=evidence,
        trusted_roots=roots,
        allow_software_test_profile=True,
    )
    assert result.key_id is not None
    db_session.rollback()

    persisted_agent = db_session.get(type(agent), agent_id)
    challenge = db_session.get(AttestationChallenge, challenge_id)
    audit = db_session.scalar(
        select(AuditRecord).where(
            AuditRecord.target_id == result.key_id,
            AuditRecord.action == "attestation.signing_key.enrolled",
        )
    )
    assert persisted_agent.signing_key_id is None
    assert challenge.consumed_at is None
    assert audit is None



def test_postgres_concurrent_enrollment_serializes_agent_state(db_session):
    if db_session.get_bind().dialect.name != "postgresql":
        pytest.skip("row-lock concurrency requires PostgreSQL")

    organization, agent, evidence, roots = _fixture(db_session)
    agent_id = agent.id
    organization_id = organization.id
    challenge_id = UUID(evidence["challenge_id"])
    db_session.commit()

    # Hold the agent row lock and transition it to the enrolled state while a
    # second transaction attempts the same first-enrollment operation.
    locked_agent = db_session.scalar(
        select(type(agent)).where(type(agent).id == agent_id).with_for_update()
    )
    locked_agent.signing_key_id = uuid4()
    locked_agent.signing_public_key = evidence["signing_public_key"]
    locked_agent.signing_key_algorithm = "ed25519"
    db_session.flush()

    started = threading.Event()
    finished = threading.Event()
    outcome = {}
    factory = sessionmaker(bind=db_session.get_bind(), expire_on_commit=False)

    def concurrent_enrollment():
        started.set()
        with factory() as other_session:
            try:
                enroll_attested_signing_key(
                    other_session,
                    authenticated_agent_id=agent_id,
                    organization_id=organization_id,
                    evidence=evidence,
                    trusted_roots=roots,
                    allow_software_test_profile=True,
                )
            except AttestedEnrollmentError as exc:
                outcome["error"] = str(exc)
                other_session.rollback()
            except Exception as exc:  # Preserve unexpected failures for assertion.
                outcome["unexpected"] = repr(exc)
                other_session.rollback()
            else:
                outcome["success"] = True
                other_session.commit()
            finally:
                finished.set()

    worker = threading.Thread(target=concurrent_enrollment, daemon=True)
    worker.start()
    assert started.wait(timeout=2)
    # The second transaction must wait for the first transaction's agent lock.
    assert not finished.wait(timeout=0.25)

    db_session.commit()
    worker.join(timeout=5)
    assert not worker.is_alive(), "concurrent enrollment did not unblock"
    assert "unexpected" not in outcome
    assert outcome.get("error") == "signing_key_already_enrolled"
    assert "success" not in outcome

    challenge = db_session.get(AttestationChallenge, challenge_id)
    assert challenge.consumed_at is None
    persisted_agent = db_session.get(type(agent), agent_id)
    assert persisted_agent.signing_key_id == locked_agent.signing_key_id
