"""Append-only durable broker lifecycle and dispatch-intent records."""
from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from aegis_cloud.models import Base


class BrokerJobEvent(Base):
    """Tenant-scoped append-only event ledger for broker recovery evidence."""

    __tablename__ = "broker_job_events"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "job_id"],
            ["broker_jobs.tenant_id", "broker_jobs.id"],
            ondelete="CASCADE",
            name="fk_broker_job_event_tenant_job",
        ),
        UniqueConstraint("tenant_id", "job_id", "sequence", name="uq_broker_event_sequence"),
        UniqueConstraint("tenant_id", "job_id", "event_key", name="uq_broker_event_key"),
        CheckConstraint("sequence > 0", name="ck_broker_event_sequence_positive"),
        CheckConstraint(
            "event_type IN ('dispatch_intent_recorded')",
            name="ck_broker_event_type",
        ),
        Index("ix_broker_job_events_tenant_job_time", "tenant_id", "job_id", "created_at"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    tenant_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    job_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    sequence: Mapped[int] = mapped_column(Integer, nullable=False)
    event_key: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    event_type: Mapped[str] = mapped_column(String(40), nullable=False)
    job_revision: Mapped[int] = mapped_column(Integer, nullable=False)
    launch_attempt_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC)
    )
