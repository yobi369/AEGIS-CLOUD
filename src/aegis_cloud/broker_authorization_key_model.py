"""Tenant-scoped public keys trusted to authorize broker requests."""

from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    LargeBinary,
    String,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from aegis_cloud.models import Base


class BrokerAuthorizationKey(Base):
    """Immutable public-key registration with one-way revocation."""

    __tablename__ = "broker_authorization_keys"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "created_by"],
            ["organization_memberships.organization_id", "organization_memberships.operator_id"],
            name="fk_broker_authorization_key_creator_membership",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "length(public_key) = 32",
            name="ck_broker_authorization_key_ed25519_length",
        ),
        CheckConstraint(
            "valid_until > valid_from",
            name="ck_broker_authorization_key_validity",
        ),
        Index(
            "ix_broker_authorization_keys_tenant_key",
            "tenant_id",
            "key_id",
            unique=True,
        ),
        Index(
            "ix_broker_authorization_keys_tenant_audience",
            "tenant_id",
            "audience",
            "revoked_at",
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    tenant_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    key_id: Mapped[str] = mapped_column(String(120), nullable=False)
    audience: Mapped[str] = mapped_column(String(120), nullable=False)
    public_key: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    valid_from: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    valid_until: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_by: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC)
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
