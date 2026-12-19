"""Persistence model for single-use device-attestation challenges."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, String, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from aegis_cloud.models import Base, utc_now


class AttestationChallenge(Base):
    """Hash-only, agent-bound challenge with bounded lifetime and atomic consumption."""

    __tablename__ = "attestation_challenges"
    __table_args__ = (
        UniqueConstraint("agent_id", "challenge_hash", name="uq_attestation_agent_challenge"),
        CheckConstraint(
            "purpose IN ('device_enrollment', 'signing_key_rotation')",
            name="ck_attestation_challenge_purpose",
        ),
        Index("ix_attestation_challenges_expires", "expires_at"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    agent_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("agents.id", ondelete="CASCADE"), nullable=False
    )
    challenge_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    purpose: Mapped[str] = mapped_column(String(32), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
