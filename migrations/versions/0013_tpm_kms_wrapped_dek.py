"""Persist KMS-wrapped data-encryption keys for TPM blob envelopes."""

import sqlalchemy as sa
from alembic import op

revision = "0013_tpm_kms_wrapped_dek"
down_revision = "0012_tpm_agent_keys"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "tpm_agent_keys",
        sa.Column("wrapped_data_key", sa.LargeBinary(), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("tpm_agent_keys", "wrapped_data_key")
