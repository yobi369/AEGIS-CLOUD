"""Expand registered public-key storage for DER-encoded ECDSA keys."""

import sqlalchemy as sa
from alembic import op

revision = "0010_agent_signing_public_key_size"
down_revision = "0009_agent_signature_algorithm"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.alter_column(
        "agents",
        "signing_public_key",
        existing_type=sa.String(length=64),
        type_=sa.String(length=2048),
        existing_nullable=True,
    )


def downgrade() -> None:
    op.execute(
        "UPDATE agents SET signing_key_id = NULL, signing_public_key = NULL, "
        "signing_key_algorithm = NULL WHERE signing_key_algorithm = 'ecdsa-p256-sha256'"
    )
    op.alter_column(
        "agents",
        "signing_public_key",
        existing_type=sa.String(length=2048),
        type_=sa.String(length=64),
        existing_nullable=True,
    )
