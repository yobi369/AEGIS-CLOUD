"""Persist the signature algorithm for each enrolled agent key."""

import sqlalchemy as sa
from alembic import op

revision = "0009_agent_signature_algorithm"
down_revision = "0008_signed_agent_events"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "agents",
        sa.Column("signing_key_algorithm", sa.String(length=32), nullable=True),
    )
    op.execute(
        "UPDATE agents SET signing_key_algorithm = 'ed25519' "
        "WHERE signing_public_key IS NOT NULL"
    )
    op.create_check_constraint(
        "ck_agent_signing_key_fields",
        "agents",
        "(signing_key_id IS NULL AND signing_public_key IS NULL "
        "AND signing_key_algorithm IS NULL) OR "
        "(signing_key_id IS NOT NULL AND signing_public_key IS NOT NULL "
        "AND signing_key_algorithm IS NOT NULL)",
    )


def downgrade() -> None:
    op.drop_constraint("ck_agent_signing_key_fields", "agents", type_="check")
    op.drop_column("agents", "signing_key_algorithm")
