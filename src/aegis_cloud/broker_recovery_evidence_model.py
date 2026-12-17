"""Append-only hash-chained broker recovery evidence records."""
from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    JSON,
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from aegis_cloud.models import Base


class BrokerRecoveryEvidence(Base):
    """Tenant/job-scoped immutable evidence ledger with a per-job hash chain."""

    __tablename__ = "broker_recovery_evidence"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "job_id"],
            ["broker_jobs.tenant_id", "broker_jobs.id"],
            name="fk_broker_recovery_evidence_tenant_job",
        ),
        UniqueConstraint(
            "tenant_id", "job_id", "id",
            name="uq_broker_recovery_evidence_tenant_job_id",
        ),
        UniqueConstraint(
            "tenant_id", "job_id", "sequence", name="uq_broker_recovery_evidence_sequence"
        ),
        UniqueConstraint(
            "tenant_id", "job_id", "evidence_key", name="uq_broker_recovery_evidence_key"
        ),
        CheckConstraint("sequence > 0", name="ck_broker_recovery_evidence_sequence_positive"),
        CheckConstraint(
            "length(previous_hash) = 64 AND length(record_hash) = 64",
            name="ck_broker_recovery_evidence_hash_lengths",
        ),
        CheckConstraint(
            "evidence_type IN ('host_observation', 'resource_inventory', "
            "'terminal_confirmation', 'artifact_integrity', 'operator_attestation')",
            name="ck_broker_recovery_evidence_type",
        ),
        Index(
            "ix_broker_recovery_evidence_tenant_job_time",
            "tenant_id",
            "job_id",
            "observed_at",
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    tenant_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    job_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    sequence: Mapped[int] = mapped_column(Integer, nullable=False)
    evidence_key: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    evidence_type: Mapped[str] = mapped_column(String(40), nullable=False)
    launch_attempt_id: Mapped[UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    source_ref: Mapped[str] = mapped_column(String(160), nullable=False)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    evidence_data: Mapped[dict] = mapped_column(JSON, nullable=False)
    previous_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    record_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC)
    )
