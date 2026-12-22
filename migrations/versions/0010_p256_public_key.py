"""Allow the P-256 SEC1 public-key encoding length."""

import sqlalchemy as sa
from alembic import op

revision = "0010_p256_public_key"
down_revision = "0009_agent_signature_algorithm"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.alter_column(
        "agents", "signing_public_key",
        existing_type=sa.String(length=64), type_=sa.String(length=128),
        existing_nullable=True,
    )


def downgrade() -> None:
    op.execute(
        "UPDATE agents SET signing_key_id = NULL, signing_public_key = NULL, "
        "signing_key_algorithm = NULL WHERE signing_key_algorithm = 'ecdsa-p256-sha256'"
    )
    op.alter_column(
        "agents", "signing_public_key",
        existing_type=sa.String(length=128), type_=sa.String(length=64),
        existing_nullable=True,
    )
