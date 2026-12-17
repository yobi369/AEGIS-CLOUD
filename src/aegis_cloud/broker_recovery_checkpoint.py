"""Ed25519-signed external checkpoints for broker recovery evidence.

This module never stores signing keys or writes checkpoints to the evidence database.
Callers must keep private keys in an independently controlled key service and
persist signed checkpoint envelopes outside the database being protected.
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
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from pydantic import BaseModel, ConfigDict, Field, field_validator

from aegis_cloud.sql_broker_recovery_evidence_store import RecoveryEvidenceVerification


class RecoveryCheckpointError(ValueError):
    """Raised when a checkpoint cannot be safely created or verified."""


class RecoveryEvidenceVerifier(Protocol):
    """Evidence-store boundary; production callers use the PostgreSQL verifier."""

    def verify(
        self, *, tenant_id: UUID, job_id: UUID
    ) -> RecoveryEvidenceVerification:
        """Recompute the complete chain for this exact tenant/job."""


class CheckpointSigner(Protocol):
    """Signing interface; private-key custody remains with the implementation."""

    def sign(self, *, key_id: str, payload: bytes) -> bytes:
        """Sign canonical checkpoint bytes using an active key identified by key_id."""


class Ed25519CheckpointSigner:
    """Small adapter around caller-supplied Ed25519 keys; keys are never persisted."""

    def __init__(self, private_keys: Mapping[str, Ed25519PrivateKey]) -> None:
        self._private_keys = dict(private_keys)

    def sign(self, *, key_id: str, payload: bytes) -> bytes:
        key = self._private_keys.get(key_id)
        if key is None:
            raise RecoveryCheckpointError("checkpoint signing key is unavailable")
        return key.sign(payload)


class RecoveryEvidenceCheckpoint(BaseModel):
    """Portable signed checkpoint intended for independent external retention."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    format_version: str = Field(default="v1", pattern=r"^v1$")
    tenant_id: UUID
    job_id: UUID
    sequence: int = Field(ge=1)
    terminal_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    checkpointed_at: datetime
    key_id: str = Field(min_length=1, max_length=120)
    signature: str = Field(pattern=r"^[A-Za-z0-9_-]{86}$")

    @field_validator("checkpointed_at")
    @classmethod
    def checkpoint_time_must_be_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("checkpointed_at must be timezone-aware")
        return value.astimezone(UTC)


class ImmutableCheckpointArchiveReceipt(BaseModel):
    """Evidence returned by an external object-lock/WORM archive adapter."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    object_key: str = Field(min_length=1, max_length=1024)
    version_id: str = Field(min_length=1, max_length=256)
    retention_until: datetime
    object_locked: bool = Field(strict=True)
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")

    @field_validator("retention_until")
    @classmethod
    def retention_time_must_be_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("archive retention timestamp must be timezone-aware")
        return value.astimezone(UTC)


class ImmutableCheckpointArchive(Protocol):
    """External archive contract; implementations must provide WORM/object lock."""

    def put_if_absent(
        self,
        *,
        object_key: str,
        body: bytes,
        retain_until: datetime,
    ) -> ImmutableCheckpointArchiveReceipt:
        """Write once and return the independently observed object-lock receipt."""


class RecoveryCheckpointVerification(BaseModel):
    """Result of signature verification against an independently trusted key set."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    valid: bool
    key_id: str
    reason: str | None = None


def canonical_checkpoint_payload(
    *,
    tenant_id: UUID,
    job_id: UUID,
    sequence: int,
    terminal_hash: str,
    checkpointed_at: datetime,
    key_id: str,
) -> bytes:
    """Serialize the exact checkpoint claims covered by the Ed25519 signature."""
    if checkpointed_at.tzinfo is None or checkpointed_at.utcoffset() is None:
        raise RecoveryCheckpointError("checkpointed_at must be timezone-aware")
    payload = {
        "format_version": "v1",
        "tenant_id": str(tenant_id),
        "job_id": str(job_id),
        "sequence": sequence,
        "terminal_hash": terminal_hash,
        "checkpointed_at": checkpointed_at.astimezone(UTC).isoformat(),
        "key_id": key_id,
    }
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def create_signed_checkpoint(
    *,
    tenant_id: UUID,
    job_id: UUID,
    sequence: int,
    evidence_store: RecoveryEvidenceVerifier,
    key_id: str,
    signer: CheckpointSigner,
    checkpointed_at: datetime | None = None,
) -> RecoveryEvidenceCheckpoint:
    """Re-verify the exact tenant/job chain immediately before signing a checkpoint."""
    verification = evidence_store.verify(tenant_id=tenant_id, job_id=job_id)
    if verification.tenant_id != tenant_id or verification.job_id != job_id:
        raise RecoveryCheckpointError("evidence verification identity does not match request")
    if not verification.valid:
        raise RecoveryCheckpointError("cannot checkpoint an invalid evidence chain")
    if verification.records_checked != sequence or sequence < 1:
        raise RecoveryCheckpointError("checkpoint sequence does not match verified records")
    if len(verification.terminal_hash) != 64:
        raise RecoveryCheckpointError("verified terminal hash is malformed")
    if not key_id or len(key_id) > 120:
        raise RecoveryCheckpointError("checkpoint key id is invalid")

    observed_at = checkpointed_at or datetime.now(UTC)
    if observed_at.tzinfo is None or observed_at.utcoffset() is None:
        raise RecoveryCheckpointError("checkpointed_at must be timezone-aware")
    observed_at = observed_at.astimezone(UTC)
    payload = canonical_checkpoint_payload(
        tenant_id=tenant_id,
        job_id=job_id,
        sequence=sequence,
        terminal_hash=verification.terminal_hash,
        checkpointed_at=observed_at,
        key_id=key_id,
    )
    signature = signer.sign(key_id=key_id, payload=payload)
    encoded_signature = base64.urlsafe_b64encode(signature).decode("ascii").rstrip("=")
    return RecoveryEvidenceCheckpoint(
        tenant_id=tenant_id,
        job_id=job_id,
        sequence=sequence,
        terminal_hash=verification.terminal_hash,
        checkpointed_at=observed_at,
        key_id=key_id,
        signature=encoded_signature,
    )


def verify_signed_checkpoint(
    checkpoint: RecoveryEvidenceCheckpoint,
    *,
    trusted_public_keys: Mapping[str, bytes],
) -> RecoveryCheckpointVerification:
    """Verify a checkpoint using an independently provisioned Ed25519 public key."""
    public_key_bytes = trusted_public_keys.get(checkpoint.key_id)
    if public_key_bytes is None:
        return RecoveryCheckpointVerification(
            valid=False, key_id=checkpoint.key_id, reason="untrusted_key_id"
        )
    try:
        public_key = Ed25519PublicKey.from_public_bytes(public_key_bytes)
        signature = base64.urlsafe_b64decode(checkpoint.signature + "==")
        payload = canonical_checkpoint_payload(
            tenant_id=checkpoint.tenant_id,
            job_id=checkpoint.job_id,
            sequence=checkpoint.sequence,
            terminal_hash=checkpoint.terminal_hash,
            checkpointed_at=checkpoint.checkpointed_at,
            key_id=checkpoint.key_id,
        )
        public_key.verify(signature, payload)
    except (InvalidSignature, ValueError):
        return RecoveryCheckpointVerification(
            valid=False, key_id=checkpoint.key_id, reason="invalid_signature"
        )
    return RecoveryCheckpointVerification(valid=True, key_id=checkpoint.key_id)


def export_checkpoint(checkpoint: RecoveryEvidenceCheckpoint) -> bytes:
    """Return a deterministic portable JSON envelope for external retention."""
    return json.dumps(
        checkpoint.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")


def public_key_bytes(key: Ed25519PublicKey) -> bytes:
    """Export a raw Ed25519 public key for independent trusted-key distribution."""
    return key.public_bytes(Encoding.Raw, PublicFormat.Raw)


def archive_signed_checkpoint(
    checkpoint: RecoveryEvidenceCheckpoint,
    *,
    archive: ImmutableCheckpointArchive,
    minimum_retention: timedelta = timedelta(days=365),
) -> ImmutableCheckpointArchiveReceipt:
    """Require independently locked retention for at least one year."""
    if minimum_retention < timedelta(days=365):
        raise RecoveryCheckpointError(
            "checkpoint archive retention must be at least one year"
        )
    body = export_checkpoint(checkpoint)
    object_key = (
        f"broker-recovery/{checkpoint.tenant_id}/{checkpoint.job_id}/"
        f"{checkpoint.sequence:020d}-{checkpoint.terminal_hash}.json"
    )
    retention_anchor = max(checkpoint.checkpointed_at, datetime.now(UTC))
    required_until = retention_anchor + minimum_retention
    receipt = archive.put_if_absent(
        object_key=object_key,
        body=body,
        retain_until=required_until,
    )
    if receipt.object_key != object_key:
        raise RecoveryCheckpointError("archive returned a different checkpoint object key")
    if not receipt.version_id:
        raise RecoveryCheckpointError("archive did not return an immutable object version")
    if not receipt.object_locked:
        raise RecoveryCheckpointError("archive did not confirm object lock")
    if receipt.retention_until < required_until:
        raise RecoveryCheckpointError("archive retention is shorter than required")
    if receipt.sha256 != hashlib.sha256(body).hexdigest():
        raise RecoveryCheckpointError("archive receipt digest does not match checkpoint")
    return receipt
