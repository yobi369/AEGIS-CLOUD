"""Persist single-use, agent-bound device-attestation challenges."""

import sqlalchemy as sa
from alembic import op

revision = "0010_attestation_challenges"
down_revision = "0009_agent_signature_algorithm"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "attestation_challenges",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("agent_id", sa.Uuid(), nullable=False),
        sa.Column("challenge_hash", sa.String(length=64), nullable=False),
        sa.Column("purpose", sa.String(length=32), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "purpose IN ('device_enrollment', 'signing_key_rotation')",
            name="ck_attestation_challenge_purpose",
        ),
        sa.ForeignKeyConstraint(
            ["agent_id"], ["agents.id"], ondelete="CASCADE",
            name="fk_attestation_challenge_agent",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "agent_id", "challenge_hash", name="uq_attestation_agent_challenge"
        ),
    )
    op.create_index(
        "ix_attestation_challenges_expires",
        "attestation_challenges",
        ["expires_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_attestation_challenges_expires", table_name="attestation_challenges")
    op.drop_table("attestation_challenges")
