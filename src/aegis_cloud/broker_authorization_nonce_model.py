"""Durable one-time broker authorization nonce records."""

from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import DateTime, Index, String, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from aegis_cloud.models import Base


class BrokerAuthorizationNonce(Base):
    """A nonce can be consumed once per signing key until its expiry."""

    __tablename__ = "broker_authorization_nonces"
    __table_args__ = (
        Index("ix_broker_authorization_nonces_expires_at", "expires_at"),
    )

    scope_id: Mapped[str] = mapped_column(String(160), primary_key=True, default="legacy-global")
    key_id: Mapped[str] = mapped_column(String(120), primary_key=True)
    nonce: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC)
    )
