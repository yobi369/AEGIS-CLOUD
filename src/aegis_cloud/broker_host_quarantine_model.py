"""Durable host-wide quarantine state for broker recovery."""

from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    String,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from aegis_cloud.models import Base


class BrokerHostQuarantine(Base):
    """Current host quarantine state; evidence history remains in the job ledger."""

    __tablename__ = "broker_host_quarantines"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "job_id"],
            ["broker_jobs.tenant_id", "broker_jobs.id"],
            ondelete="RESTRICT",
            name="fk_broker_host_quarantine_tenant_job",
        ),
        CheckConstraint(
            "host_ref ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,159}$'",
            name="ck_broker_host_quarantine_host_ref",
        ),
        CheckConstraint(
            "status IN ('quarantined', 'cleared')",
            name="ck_broker_host_quarantine_status",
        ),
        CheckConstraint(
            "reason_code IN ('inventory_incomplete', 'ownership_ambiguous', "
            "'active_resources_observed', 'observer_untrusted', "
            "'evidence_integrity_failure', 'teardown_unverified', "
            "'operator_review_required')",
            name="ck_broker_host_quarantine_reason",
        ),
        CheckConstraint(
            "evidence_hash IS NULL OR evidence_hash ~ '^[a-f0-9]{64}$'",
            name="ck_broker_host_quarantine_evidence_hash",
        ),
        CheckConstraint(
            "clearance_evidence_hash IS NULL OR clearance_evidence_hash ~ '^[a-f0-9]{64}$'",
            name="ck_broker_host_quarantine_clearance_hash",
        ),
        CheckConstraint(
            "(status = 'quarantined' AND cleared_at IS NULL AND cleared_by IS NULL "
            "AND clearance_ref IS NULL AND clearance_evidence_hash IS NULL) OR "
            "(status = 'cleared' AND cleared_at IS NOT NULL AND cleared_by IS NOT NULL "
            "AND clearance_ref IS NOT NULL AND clearance_evidence_hash IS NOT NULL)",
            name="ck_broker_host_quarantine_clearance_state",
        ),
        Index(
            "ix_broker_host_quarantines_status_observed",
            "status",
            "last_observed_at",
        ),
    )

    host_ref: Mapped[str] = mapped_column(String(160), primary_key=True)
    tenant_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    job_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    launch_attempt_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    reason_code: Mapped[str] = mapped_column(String(48), nullable=False)
    evidence_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="quarantined")
    quarantined_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC)
    )
    last_observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC)
    )
    cleared_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cleared_by: Mapped[UUID | None] = mapped_column(Uuid(as_uuid=True))
    clearance_ref: Mapped[str | None] = mapped_column(String(160))
    clearance_evidence_hash: Mapped[str | None] = mapped_column(String(64))
