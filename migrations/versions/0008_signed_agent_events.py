"""Add Ed25519 agent signing keys and replay-protected event nonces."""

import sqlalchemy as sa
from alembic import op

revision = "0008_signed_agent_events"
down_revision = "0007_response_proposals"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("agents", sa.Column("signing_key_id", sa.Uuid(), nullable=True))
    op.add_column("agents", sa.Column("signing_public_key", sa.String(length=64), nullable=True))
    op.create_table(
        "agent_event_nonces",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("agent_id", sa.Uuid(), nullable=False),
        sa.Column("nonce_hash", sa.String(length=64), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["agent_id"], ["agents.id"], ondelete="CASCADE",
            name="fk_agent_event_nonce_agent",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("agent_id", "nonce_hash", name="uq_agent_event_nonce"),
    )
    op.create_index(
        "ix_agent_event_nonces_expires", "agent_event_nonces", ["expires_at"]
    )


def downgrade() -> None:
    op.drop_index("ix_agent_event_nonces_expires", table_name="agent_event_nonces")
    op.drop_table("agent_event_nonces")
    op.drop_column("agents", "signing_public_key")
    op.drop_column("agents", "signing_key_id")
