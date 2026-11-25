"""Durable SQLAlchemy record for broker job reservations and lifecycle state."""
from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from aegis_cloud.models import Base


class BrokerJob(Base):
    """Tenant-scoped durable broker job identity and revisioned state."""

    __tablename__ = "broker_jobs"
    __table_args__ = (
        UniqueConstraint("tenant_id", "idempotency_key", name="uq_broker_job_tenant_idempotency"),
        UniqueConstraint("tenant_id", "id", name="uq_broker_job_tenant_id"),
        CheckConstraint(
            "state IN ('accepted', 'queued', 'starting', 'running', 'succeeded', "
            "'failed', 'timed_out', 'terminating', 'terminated', 'indeterminate')",
            name="ck_broker_job_state",
        ),
        CheckConstraint("revision >= 0", name="ck_broker_job_revision_nonnegative"),
        Index("ix_broker_jobs_tenant_state_created", "tenant_id", "state", "created_at"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    tenant_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    idempotency_key: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    request_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    request_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    state: Mapped[str] = mapped_column(String(20), nullable=False, default="accepted")
    revision: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC)
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC)
    )
