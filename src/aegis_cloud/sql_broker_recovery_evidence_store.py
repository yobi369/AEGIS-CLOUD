"""PostgreSQL append-only hash-chained broker recovery evidence ledger."""

import hashlib
import json
from datetime import UTC, datetime
from enum import StrEnum
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

# ruff: noqa: I001 -- preserve explicit model dependency grouping in this module.
from aegis_cloud.broker_job_persistence_model import BrokerJob
from aegis_cloud.broker_recovery_evidence_model import BrokerRecoveryEvidence


GENESIS_HASH = "0" * 64
_MAX_EVIDENCE_BYTES = 16_384
_FORBIDDEN_KEY_PARTS = (
    "secret",
    "password",
    "credential",
    "private_key",
    "access_token",
    "refresh_token",
    "authorization",
    "bearer",
    "command",
    "shell",
    "environment",
)


class RecoveryEvidenceError(ValueError):
    """Raised when evidence cannot be safely or consistently recorded."""


class RecoveryEvidenceType(StrEnum):
    HOST_OBSERVATION = "host_observation"
    RESOURCE_INVENTORY = "resource_inventory"
    TERMINAL_CONFIRMATION = "terminal_confirmation"
    ARTIFACT_INTEGRITY = "artifact_integrity"
    OPERATOR_ATTESTATION = "operator_attestation"


class RecoveryEvidenceInput(BaseModel):
    """Bounded evidence metadata; data is untrusted descriptive JSON only."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    evidence_key: UUID
    evidence_type: RecoveryEvidenceType
    launch_attempt_id: UUID | None = None
    source_ref: str = Field(min_length=1, max_length=160, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/-]*$")
    observed_at: datetime
    evidence_data: dict[str, object]

    @field_validator("observed_at")
    @classmethod
    def require_aware_observation_time(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("observed_at must be timezone-aware")
        return value.astimezone(UTC)

    @field_validator("evidence_data")
    @classmethod
    def validate_bounded_untrusted_data(cls, value: dict[str, object]) -> dict[str, object]:
        def inspect(item: object, depth: int = 0) -> None:
            if depth > 8:
                raise ValueError("evidence_data nesting exceeds 8 levels")
            if isinstance(item, dict):
                for key, nested in item.items():
                    if not isinstance(key, str) or not key or len(key) > 80:
                        raise ValueError(
                            "evidence_data keys must be non-empty strings up to 80 characters"
                        )
                    normalized = key.lower().replace("-", "_")
                    if any(part in normalized for part in _FORBIDDEN_KEY_PARTS):
                        raise ValueError(
                            "evidence_data contains a prohibited sensitive or executable field"
                        )
                    inspect(nested, depth + 1)
            elif isinstance(item, list):
                if len(item) > 100:
                    raise ValueError("evidence_data arrays may contain at most 100 items")
                for nested in item:
                    inspect(nested, depth + 1)
            elif item is None or isinstance(item, (str, int, float, bool)):
                if isinstance(item, str) and len(item) > 2_000:
                    raise ValueError("evidence_data strings may not exceed 2000 characters")
                if isinstance(item, float) and (item != item or abs(item) == float("inf")):
                    raise ValueError("evidence_data numbers must be finite")
            else:
                raise ValueError("evidence_data must contain JSON-compatible values")

        inspect(value)
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
        if len(encoded.encode("utf-8")) > _MAX_EVIDENCE_BYTES:
            raise ValueError("evidence_data exceeds 16 KiB")
        return value


class RecoveryEvidenceRecord(BaseModel):
    """Immutable persisted evidence receipt."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: UUID
    tenant_id: UUID
    job_id: UUID
    sequence: int
    evidence_key: UUID
    evidence_type: RecoveryEvidenceType
    launch_attempt_id: UUID | None
    source_ref: str
    observed_at: datetime
    evidence_data: dict[str, object]
    previous_hash: str
    record_hash: str
    created_at: datetime


class RecoveryEvidenceVerification(BaseModel):
    """Result of recomputing a complete per-job evidence hash chain."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    valid: bool
    tenant_id: UUID
    job_id: UUID
    records_checked: int
    broken_sequence: int | None = None
    reason: str | None = None
    terminal_hash: str


def _canonical_record(
    *,
    record_id: UUID,
    tenant_id: UUID,
    job_id: UUID,
    sequence: int,
    evidence_key: UUID,
    evidence_type: str,
    launch_attempt_id: UUID | None,
    source_ref: str,
    observed_at: datetime,
    evidence_data: dict[str, object],
    previous_hash: str,
) -> bytes:
    payload = {
        "id": str(record_id),
        "tenant_id": str(tenant_id),
        "job_id": str(job_id),
        "sequence": sequence,
        "evidence_key": str(evidence_key),
        "evidence_type": evidence_type,
        "launch_attempt_id": str(launch_attempt_id) if launch_attempt_id else None,
        "source_ref": source_ref,
        "observed_at": observed_at.astimezone(UTC).isoformat(),
        "evidence_data": evidence_data,
        "previous_hash": previous_hash,
    }
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def _record_hash(**values: object) -> str:
    return hashlib.sha256(_canonical_record(**values)).hexdigest()


def _to_record(row: BrokerRecoveryEvidence) -> RecoveryEvidenceRecord:
    return RecoveryEvidenceRecord(
        id=row.id,
        tenant_id=row.tenant_id,
        job_id=row.job_id,
        sequence=row.sequence,
        evidence_key=row.evidence_key,
        evidence_type=RecoveryEvidenceType(row.evidence_type),
        launch_attempt_id=row.launch_attempt_id,
        source_ref=row.source_ref,
        observed_at=row.observed_at,
        evidence_data=row.evidence_data,
        previous_hash=row.previous_hash,
        record_hash=row.record_hash,
        created_at=row.created_at,
    )


class SqlBrokerRecoveryEvidenceStore:
    """Tenant-scoped evidence store; caller owns the transaction and commit."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def _require_postgres(self) -> None:
        if self._session.bind is None or self._session.bind.dialect.name != "postgresql":
            raise RecoveryEvidenceError("recovery evidence ledger requires PostgreSQL")

    def append(
        self,
        *,
        tenant_id: UUID,
        job_id: UUID,
        evidence: RecoveryEvidenceInput,
    ) -> RecoveryEvidenceRecord:
        """Append evidence under a locked job row; commit is caller-controlled."""
        self._require_postgres()
        job = self._session.scalar(
            select(BrokerJob)
            .where(BrokerJob.tenant_id == tenant_id, BrokerJob.id == job_id)
            .with_for_update()
        )
        if job is None:
            raise RecoveryEvidenceError("broker job was not found for this tenant")

        existing = self._session.scalar(
            select(BrokerRecoveryEvidence).where(
                BrokerRecoveryEvidence.tenant_id == tenant_id,
                BrokerRecoveryEvidence.job_id == job_id,
                BrokerRecoveryEvidence.evidence_key == evidence.evidence_key,
            )
        )
        if existing is not None:
            expected = _record_hash(
                record_id=existing.id,
                tenant_id=tenant_id,
                job_id=job_id,
                sequence=existing.sequence,
                evidence_key=evidence.evidence_key,
                evidence_type=evidence.evidence_type.value,
                launch_attempt_id=evidence.launch_attempt_id,
                source_ref=evidence.source_ref,
                observed_at=evidence.observed_at,
                evidence_data=evidence.evidence_data,
                previous_hash=existing.previous_hash,
            )
            if expected != existing.record_hash:
                raise RecoveryEvidenceError(
                    "existing evidence key conflicts with supplied evidence"
                )
            return _to_record(existing)

        previous = self._session.scalar(
            select(BrokerRecoveryEvidence)
            .where(
                BrokerRecoveryEvidence.tenant_id == tenant_id,
                BrokerRecoveryEvidence.job_id == job_id,
            )
            .order_by(BrokerRecoveryEvidence.sequence.desc())
            .limit(1)
        )
        sequence = previous.sequence + 1 if previous else 1
        previous_hash = previous.record_hash if previous else GENESIS_HASH
        record_id = uuid4()
        values = {
            "record_id": record_id,
            "tenant_id": tenant_id,
            "job_id": job_id,
            "sequence": sequence,
            "evidence_key": evidence.evidence_key,
            "evidence_type": evidence.evidence_type.value,
            "launch_attempt_id": evidence.launch_attempt_id,
            "source_ref": evidence.source_ref,
            "observed_at": evidence.observed_at,
            "evidence_data": evidence.evidence_data,
            "previous_hash": previous_hash,
        }
        row = BrokerRecoveryEvidence(
            id=record_id,
            tenant_id=tenant_id,
            job_id=job_id,
            sequence=sequence,
            evidence_key=evidence.evidence_key,
            evidence_type=evidence.evidence_type.value,
            launch_attempt_id=evidence.launch_attempt_id,
            source_ref=evidence.source_ref,
            observed_at=evidence.observed_at,
            evidence_data=evidence.evidence_data,
            previous_hash=previous_hash,
            record_hash=_record_hash(**values),
        )
        self._session.add(row)
        self._session.flush()
        return _to_record(row)

    def verify(
        self, *, tenant_id: UUID, job_id: UUID
    ) -> RecoveryEvidenceVerification:
        """Recompute all hashes and sequence links; never trust stored verified flags."""
        self._require_postgres()
        job_exists = self._session.scalar(
            select(BrokerJob.id).where(
                BrokerJob.tenant_id == tenant_id, BrokerJob.id == job_id
            )
        )
        if job_exists is None:
            raise RecoveryEvidenceError("broker job was not found for this tenant")
        rows = self._session.scalars(
            select(BrokerRecoveryEvidence)
            .where(
                BrokerRecoveryEvidence.tenant_id == tenant_id,
                BrokerRecoveryEvidence.job_id == job_id,
            )
            .order_by(BrokerRecoveryEvidence.sequence.asc())
        ).all()
        previous_hash = GENESIS_HASH
        for expected_sequence, row in enumerate(rows, start=1):
            if row.sequence != expected_sequence:
                return RecoveryEvidenceVerification(
                    valid=False,
                    tenant_id=tenant_id,
                    job_id=job_id,
                    records_checked=expected_sequence - 1,
                    broken_sequence=row.sequence,
                    reason="sequence_gap_or_reordering",
                    terminal_hash=previous_hash,
                )
            if row.previous_hash != previous_hash:
                return RecoveryEvidenceVerification(
                    valid=False,
                    tenant_id=tenant_id,
                    job_id=job_id,
                    records_checked=expected_sequence - 1,
                    broken_sequence=row.sequence,
                    reason="previous_hash_mismatch",
                    terminal_hash=previous_hash,
                )
            try:
                calculated = _record_hash(
                    record_id=row.id,
                    tenant_id=row.tenant_id,
                    job_id=row.job_id,
                    sequence=row.sequence,
                    evidence_key=row.evidence_key,
                    evidence_type=row.evidence_type,
                    launch_attempt_id=row.launch_attempt_id,
                    source_ref=row.source_ref,
                    observed_at=row.observed_at,
                    evidence_data=row.evidence_data,
                    previous_hash=row.previous_hash,
                )
            except (TypeError, ValueError):
                return RecoveryEvidenceVerification(
                    valid=False,
                    tenant_id=tenant_id,
                    job_id=job_id,
                    records_checked=expected_sequence - 1,
                    broken_sequence=row.sequence,
                    reason="record_not_canonicalizable",
                    terminal_hash=previous_hash,
                )
            if calculated != row.record_hash:
                return RecoveryEvidenceVerification(
                    valid=False,
                    tenant_id=tenant_id,
                    job_id=job_id,
                    records_checked=expected_sequence - 1,
                    broken_sequence=row.sequence,
                    reason="record_hash_mismatch",
                    terminal_hash=previous_hash,
                )
            previous_hash = row.record_hash
        return RecoveryEvidenceVerification(
            valid=True,
            tenant_id=tenant_id,
            job_id=job_id,
            records_checked=len(rows),
            terminal_hash=previous_hash,
        )
