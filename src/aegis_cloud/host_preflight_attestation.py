"""Signed, freshness-bounded host preflight attestations.

This verifies evidence supplied by a separately reviewed collector. It does not
collect host state, prove that reported controls are enforced, or launch a runtime.
"""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Protocol
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, field_validator

from aegis_cloud.host_preflight import (
    HostPreflightCheck,
    HostPreflightSnapshot,
    evaluate_host_preflight,
)


class HostPreflightAttestationError(ValueError):
    """Raised when host evidence cannot be independently authenticated."""


class HostPreflightChallengeStore(Protocol):
    """One-time challenge consumer; production implementations must be durable."""

    def consume(
        self,
        *,
        scope_id: str,
        key_id: str,
        nonce: UUID,
        expires_at: datetime,
    ) -> bool:
        """Atomically consume a challenge once, scoped to an attestor and host."""


class HostPreflightSigner(Protocol):
    """External signer interface; private key custody remains outside AEGIS."""

    def sign(self, *, key_id: str, payload: bytes) -> bytes:
        """Sign canonical host-preflight evidence."""


class HostPreflightAttestation(BaseModel):
    """Signed, portable host snapshot with a short validity window."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    snapshot: HostPreflightSnapshot
    key_id: str = Field(min_length=1, max_length=120)
    challenge: UUID
    issued_at: datetime
    expires_at: datetime
    signature: str = Field(pattern=r"^[A-Za-z0-9_-]{86}$")

    @field_validator("issued_at", "expires_at")
    @classmethod
    def timestamps_must_be_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("attestation timestamps must be timezone-aware")
        return value.astimezone(UTC)


class AttestedHostPreflightReport(BaseModel):
    """Host admission report whose source snapshot passed signature and freshness checks."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    host_ref: str
    attested: bool
    attestor_key_id: str
    verified_at: datetime
    eligible: bool
    checks: tuple[HostPreflightCheck, ...]


def canonical_host_preflight_payload(
    *,
    snapshot: HostPreflightSnapshot,
    key_id: str,
    challenge: UUID,
    issued_at: datetime,
    expires_at: datetime,
) -> bytes:
    """Serialize every host observation and attestation claim deterministically."""
    if (
        issued_at.tzinfo is None
        or issued_at.utcoffset() is None
        or expires_at.tzinfo is None
        or expires_at.utcoffset() is None
    ):
        raise HostPreflightAttestationError(
            "attestation timestamps must be timezone-aware"
        )
    payload = {
        "format_version": "v1",
        "key_id": key_id,
        "challenge": str(challenge),
        "issued_at": issued_at.astimezone(UTC).isoformat(),
        "expires_at": expires_at.astimezone(UTC).isoformat(),
        "snapshot": snapshot.model_dump(mode="json"),
    }
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def create_host_preflight_attestation(
    *,
    snapshot: HostPreflightSnapshot,
    key_id: str,
    signer: HostPreflightSigner,
    challenge: UUID,
    issued_at: datetime | None = None,
    expires_at: datetime | None = None,
) -> HostPreflightAttestation:
    """Ask an external signer to attest to the exact read-only host snapshot."""
    issued = issued_at or datetime.now(UTC)
    expires = expires_at or issued + timedelta(minutes=2)
    if (
        issued.tzinfo is None
        or issued.utcoffset() is None
        or expires.tzinfo is None
        or expires.utcoffset() is None
    ):
        raise HostPreflightAttestationError(
            "host attestation timestamps must be timezone-aware"
        )
    issued = issued.astimezone(UTC)
    expires = expires.astimezone(UTC)
    if expires <= issued or expires > issued + timedelta(minutes=5):
        raise HostPreflightAttestationError(
            "host attestation validity must be positive and no longer than five minutes"
        )
    if snapshot.observed_at > issued:
        raise HostPreflightAttestationError(
            "host snapshot cannot be observed after attestation issuance"
        )
    challenge_value = challenge
    payload = canonical_host_preflight_payload(
        snapshot=snapshot,
        key_id=key_id,
        challenge=challenge_value,
        issued_at=issued,
        expires_at=expires,
    )
    signature = signer.sign(key_id=key_id, payload=payload)
    if len(signature) != 64:
        raise HostPreflightAttestationError(
            "host attestor returned a malformed Ed25519 signature"
        )
    encoded = base64.urlsafe_b64encode(signature).decode("ascii").rstrip("=")
    return HostPreflightAttestation(
        snapshot=snapshot,
        key_id=key_id,
        challenge=challenge_value,
        issued_at=issued,
        expires_at=expires,
        signature=encoded,
    )


class Ed25519HostPreflightVerifier:
    """Verify host attestations against an independently provisioned public-key map."""

    def __init__(self, trusted_public_keys: Mapping[str, bytes]) -> None:
        self._trusted_public_keys = dict(trusted_public_keys)

    def verify(
        self,
        attestation: HostPreflightAttestation,
        *,
        expected_host_ref: str,
        expected_challenge: UUID,
        replay_store: HostPreflightChallengeStore,
        now: datetime | None = None,
        maximum_snapshot_age: timedelta = timedelta(minutes=5),
        maximum_future_skew: timedelta = timedelta(seconds=30),
    ) -> AttestedHostPreflightReport:
        current = now or datetime.now(UTC)
        if current.tzinfo is None or current.utcoffset() is None:
            raise HostPreflightAttestationError("verification time must be timezone-aware")
        current = current.astimezone(UTC)
        if (
            maximum_snapshot_age <= timedelta(0)
            or maximum_snapshot_age > timedelta(minutes=5)
            or maximum_future_skew < timedelta(0)
            or maximum_future_skew > timedelta(seconds=30)
        ):
            raise HostPreflightAttestationError(
                "host attestation freshness bounds may be tightened but not relaxed"
            )
        if not expected_host_ref:
            raise HostPreflightAttestationError("expected host reference is required")

        if attestation.snapshot.host_ref != expected_host_ref:
            raise HostPreflightAttestationError("host reference does not match")
        if attestation.challenge != expected_challenge:
            raise HostPreflightAttestationError("host attestation challenge does not match")
        if attestation.issued_at > current + maximum_future_skew:
            raise HostPreflightAttestationError("host attestation is issued in the future")
        if attestation.expires_at <= current:
            raise HostPreflightAttestationError("host attestation has expired")
        if attestation.expires_at > attestation.issued_at + timedelta(minutes=5):
            raise HostPreflightAttestationError("host attestation validity exceeds five minutes")
        if attestation.snapshot.observed_at > attestation.issued_at:
            raise HostPreflightAttestationError("host snapshot postdates attestation")
        if attestation.snapshot.observed_at > current + maximum_future_skew:
            raise HostPreflightAttestationError("host snapshot is from the future")
        if current - attestation.snapshot.observed_at > maximum_snapshot_age:
            raise HostPreflightAttestationError("host snapshot is stale")

        public_key_bytes = self._trusted_public_keys.get(attestation.key_id)
        if public_key_bytes is None:
            raise HostPreflightAttestationError("host attestor key is not trusted")
        try:
            signature = base64.urlsafe_b64decode(
                attestation.signature + "=" * (-len(attestation.signature) % 4)
            )
            payload = canonical_host_preflight_payload(
                snapshot=attestation.snapshot,
                key_id=attestation.key_id,
                challenge=attestation.challenge,
                issued_at=attestation.issued_at,
                expires_at=attestation.expires_at,
            )
            Ed25519PublicKey.from_public_bytes(public_key_bytes).verify(
                signature, payload
            )
        except (InvalidSignature, ValueError) as exc:
            raise HostPreflightAttestationError(
                "host attestation signature is invalid"
            ) from exc

        challenge_scope = hashlib.sha256(
            f"{attestation.snapshot.host_ref}:{attestation.key_id}".encode()
        ).hexdigest()
        try:
            consumed = replay_store.consume(
                scope_id=f"host:{challenge_scope}",
                key_id=f"host-preflight:{challenge_scope}",
                nonce=attestation.challenge,
                expires_at=attestation.expires_at,
            )
        except Exception as exc:
            raise HostPreflightAttestationError(
                "host attestation challenge store is unavailable"
            ) from exc
        if not consumed:
            raise HostPreflightAttestationError(
                "host attestation challenge has already been consumed"
            )

        report = evaluate_host_preflight(attestation.snapshot)
        return AttestedHostPreflightReport(
            host_ref=report.host_ref,
            attested=True,
            attestor_key_id=attestation.key_id,
            verified_at=current,
            eligible=report.eligible,
            checks=report.checks,
        )
