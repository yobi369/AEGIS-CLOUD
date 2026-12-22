"""Issue and atomically consume short-lived attestation challenges."""

import hashlib
import secrets
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy import delete, exists, select, update
from sqlalchemy.orm import Session

from aegis_cloud.attestation_models import AttestationChallenge
from aegis_cloud.models import Agent, Organization

ALLOWED_ATTESTATION_PURPOSES = frozenset({"device_enrollment", "signing_key_rotation"})
ATTESTATION_CHALLENGE_TTL = timedelta(seconds=120)


def issue_attestation_challenge(
    session: Session, *, agent_id: UUID, purpose: str, now: datetime | None = None
) -> tuple[UUID, str, datetime]:
    """Issue a random 256-bit challenge; persist only its SHA-256 digest."""
    if purpose not in ALLOWED_ATTESTATION_PURPOSES:
        raise ValueError("unsupported attestation purpose")
    issued_at = now or datetime.now(UTC)
    if issued_at.tzinfo is None or issued_at.utcoffset() is None:
        raise ValueError("challenge issue time must be timezone-aware")

    # Bound storage growth for this agent without deleting still-valid challenges.
    session.execute(
        delete(AttestationChallenge).where(
            AttestationChallenge.agent_id == agent_id,
            AttestationChallenge.expires_at <= issued_at,
        )
    )
    raw_challenge = secrets.token_urlsafe(32)
    challenge_id = uuid4()
    expires_at = issued_at + ATTESTATION_CHALLENGE_TTL
    session.add(
        AttestationChallenge(
            id=challenge_id,
            agent_id=agent_id,
            challenge_hash=hashlib.sha256(raw_challenge.encode("ascii")).hexdigest(),
            purpose=purpose,
            expires_at=expires_at,
        )
    )
    session.flush()
    return challenge_id, raw_challenge, expires_at


def consume_attestation_challenge(
    session: Session,
    *,
    agent_id: UUID,
    challenge_id: UUID,
    challenge: str,
    purpose: str,
    now: datetime | None = None,
) -> bool:
    """Atomically consume a challenge after a trusted verifier validates its evidence.

    This primitive does not validate TPM/HSM evidence. Callers must first complete
    independent evidence, trust-chain, revocation, and policy verification. A false
    result means the challenge is unknown, mismatched, expired, revoked, or consumed.
    Database errors propagate so callers fail closed.
    """
    if purpose not in ALLOWED_ATTESTATION_PURPOSES:
        return False
    if not isinstance(challenge, str) or not 32 <= len(challenge) <= 128:
        return False
    consumed_at = now or datetime.now(UTC)
    if consumed_at.tzinfo is None or consumed_at.utcoffset() is None:
        return False
    try:
        digest = hashlib.sha256(challenge.encode("ascii")).hexdigest()
    except UnicodeEncodeError:
        return False
    active_organization = exists(
        select(Organization.id).where(
            Organization.id == Agent.organization_id,
            Organization.is_active.is_(True),
        )
    )
    result = session.execute(
        update(AttestationChallenge)
        .where(
            AttestationChallenge.id == challenge_id,
            AttestationChallenge.agent_id == agent_id,
            AttestationChallenge.challenge_hash == digest,
            AttestationChallenge.purpose == purpose,
            AttestationChallenge.expires_at > consumed_at,
            AttestationChallenge.consumed_at.is_(None),
            Agent.id == AttestationChallenge.agent_id,
            Agent.revoked_at.is_(None),
            active_organization,
        )
        .values(consumed_at=consumed_at)
        .execution_options(synchronize_session=False)
    )
    return result.rowcount == 1
