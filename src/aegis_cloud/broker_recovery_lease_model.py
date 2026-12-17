"""Persistent fenced lease for exclusive broker recovery ownership."""
from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    Integer,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from aegis_cloud.models import Base


class BrokerRecoveryLease(Base):
    """One tenant/job lease with a monotonically increasing fencing token."""

    __tablename__ = "broker_recovery_leases"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "job_id"],
            ["broker_jobs.tenant_id", "broker_jobs.id"],
            ondelete="CASCADE",
            name="fk_broker_recovery_lease_tenant_job",
        ),
        UniqueConstraint("tenant_id", "job_id", name="uq_broker_recovery_lease_job"),
        CheckConstraint("fencing_token > 0", name="ck_broker_recovery_fencing_positive"),
        Index("ix_broker_recovery_lease_expiry", "expires_at"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    tenant_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    job_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    owner_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    fencing_token: Mapped[int] = mapped_column(Integer, nullable=False)
    acquired_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC)
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
