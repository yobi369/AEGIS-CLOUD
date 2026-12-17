"""Durable host quarantine cases and one-time release authorizations."""
from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    String,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from aegis_cloud.models import Base


class BrokerQuarantineCase(Base):
    """Tenant/job/attempt-bound quarantine recommendation and recorded disposition."""

    __tablename__ = "broker_quarantine_cases"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "job_id"],
            ["broker_jobs.tenant_id", "broker_jobs.id"],
            name="fk_broker_quarantine_case_tenant_job",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "job_id", "evidence_record_id"],
            [
                "broker_recovery_evidence.tenant_id",
                "broker_recovery_evidence.job_id",
                "broker_recovery_evidence.id",
            ],
            name="fk_broker_quarantine_case_tenant_job_evidence",
        ),
        UniqueConstraint(
            "tenant_id", "id", name="uq_broker_quarantine_case_tenant_id"
        ),
        UniqueConstraint(
            "tenant_id", "job_id", "launch_attempt_id",
            name="uq_broker_quarantine_case_attempt",
        ),
        UniqueConstraint(
            "tenant_id", "idempotency_key",
            name="uq_broker_quarantine_case_idempotency",
        ),
        CheckConstraint(
            "status IN ('active', 'released')",
            name="ck_broker_quarantine_case_status",
        ),
        CheckConstraint("length(evidence_hash) = 64", name="ck_broker_quarantine_evidence_hash"),
        Index("ix_broker_quarantine_case_host_status", "host_ref", "status"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    tenant_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    job_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    launch_attempt_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    host_ref: Mapped[str] = mapped_column(String(160), nullable=False)
    evidence_record_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    evidence_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    reason_code: Mapped[str] = mapped_column(String(80), nullable=False)
    idempotency_key: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="active")
    release_authorization_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC)
    )
    released_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class BrokerQuarantineReleaseAuthorization(Base):
    """Single-use, evidence-bound operator approval receipt."""

    __tablename__ = "broker_quarantine_release_authorizations"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "case_id"],
            ["broker_quarantine_cases.tenant_id", "broker_quarantine_cases.id"],
            name="fk_broker_quarantine_authorization_case",
        ),
        UniqueConstraint("authorization_id", name="uq_broker_quarantine_authorization_id"),
        CheckConstraint(
            "length(evidence_hash) = 64 AND length(proof_hash) = 64",
            name="ck_broker_quarantine_authorization_hashes",
        ),
        Index("ix_broker_quarantine_authorization_expiry", "expires_at"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    tenant_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    case_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    authorization_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    approver_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    authorization_evidence_ref: Mapped[str] = mapped_column(String(160), nullable=False)
    evidence_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    proof_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    authorized_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
