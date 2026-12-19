"""Atomic registration of a signing key after trusted attestation verification."""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis_cloud.attestation_evidence import verify_software_test_attestation
from aegis_cloud.models import Agent, AuditRecord


class AttestedEnrollmentError(ValueError):
    """Enrollment rejected without exposing sensitive verifier internals."""


@dataclass(frozen=True)
class EnrolledSigningKey:
    """Metadata for a registered key; never includes private key material."""

    key_id: UUID
    agent_id: UUID
    algorithm: str
    purpose: str
    evidence_digest: str


def enroll_attested_signing_key(
    session: Session,
    *,
    authenticated_agent_id: UUID,
    organization_id: UUID,
    evidence: Mapping[str, object],
    trusted_roots: Mapping[str, bytes],
    revoked_root_ids: frozenset[str] = frozenset(),
    allow_software_test_profile: bool = False,
    now: datetime | None = None,
) -> EnrolledSigningKey:
    """Verify evidence and stage key registration plus audit in the caller's transaction.

    The caller MUST commit the session to persist the consumed challenge, key
    registration, and audit record together. Any exception or failed commit must
    roll the entire transaction back. This function deliberately never commits.
    """
    # Serialize enrollment and rotation decisions before consuming the challenge.
    # Otherwise two concurrent requests could both verify/consume separate challenges
    # before either observes the other's signing-key state transition.
    agent = session.scalar(
        select(Agent)
        .where(
            Agent.id == authenticated_agent_id,
            Agent.organization_id == organization_id,
            Agent.revoked_at.is_(None),
        )
        .with_for_update()
    )
    if agent is None:
        raise AttestedEnrollmentError("agent_unavailable")

    verified = verify_software_test_attestation(
        session,
        authenticated_agent_id=authenticated_agent_id,
        evidence=evidence,
        trusted_roots=trusted_roots,
        revoked_root_ids=revoked_root_ids,
        allow_software_test_profile=allow_software_test_profile,
        now=now,
    )

    if verified.purpose == "device_enrollment":
        if agent.signing_key_id is not None:
            raise AttestedEnrollmentError("signing_key_already_enrolled")
    elif verified.purpose == "signing_key_rotation":
        if agent.signing_key_id is None:
            raise AttestedEnrollmentError("signing_key_not_enrolled")
    else:  # Defensive guard if verifier's purpose allowlist changes.
        raise AttestedEnrollmentError("unsupported_enrollment_purpose")

    key_id = uuid4()
    agent.signing_key_id = key_id
    agent.signing_public_key = verified.signing_public_key
    agent.signing_key_algorithm = verified.signing_key_algorithm
    session.add(
        AuditRecord(
            organization_id=organization_id,
            actor_type="agent",
            actor_id=authenticated_agent_id,
            action=(
                "attestation.signing_key.enrolled"
                if verified.purpose == "device_enrollment"
                else "attestation.signing_key.rotated"
            ),
            target_id=key_id,
            details={
                "algorithm": verified.signing_key_algorithm,
                "purpose": verified.purpose,
                "challenge_id": str(verified.challenge_id),
                "attestation_profile": "software_test",
                "evidence_digest": verified.evidence_digest,
                "root_id": verified.root_id,
            },
        )
    )
    session.flush()
    return EnrolledSigningKey(
        key_id=key_id,
        agent_id=authenticated_agent_id,
        algorithm=verified.signing_key_algorithm,
        purpose=verified.purpose,
        evidence_digest=verified.evidence_digest,
    )
