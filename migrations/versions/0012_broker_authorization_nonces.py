"""Persist one-time broker authorization nonces."""

import sqlalchemy as sa
from alembic import op

revision = "0012_broker_authorization_nonces"
down_revision = "0011_broker_recovery_evidence"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "broker_authorization_nonces",
        sa.Column("key_id", sa.String(length=120), nullable=False),
        sa.Column("nonce", sa.Uuid(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("key_id", "nonce"),
    )
    op.create_index(
        "ix_broker_authorization_nonces_expires_at",
        "broker_authorization_nonces",
        ["expires_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_broker_authorization_nonces_expires_at",
        table_name="broker_authorization_nonces",
    )
    op.drop_table("broker_authorization_nonces")
