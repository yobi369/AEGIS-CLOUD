"""Add encrypted TPM agent-key storage and lifecycle metadata."""

import sqlalchemy as sa
from alembic import op

revision = "0012_tpm_agent_keys"
down_revision = "0011_p256_public_key"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "tpm_agent_keys",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("agent_id", sa.Uuid(), nullable=False),
        sa.Column("key_version", sa.Integer(), nullable=False),
        sa.Column("key_state", sa.String(length=16), nullable=False),
        sa.Column("encryption_key_id", sa.String(length=128), nullable=False),
        sa.Column("blob_nonce", sa.LargeBinary(length=12), nullable=False),
        sa.Column("encrypted_private_blob", sa.LargeBinary(), nullable=False),
        sa.Column("public_blob", sa.LargeBinary(), nullable=False),
        sa.Column("public_key_x", sa.LargeBinary(length=32), nullable=False),
        sa.Column("public_key_y", sa.LargeBinary(length=32), nullable=False),
        sa.Column("tpm_name", sa.LargeBinary(), nullable=False),
        sa.Column("tpm_parent_name", sa.LargeBinary(), nullable=False),
        sa.Column("public_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revocation_reason", sa.String(length=500), nullable=True),
        sa.CheckConstraint("key_state IN ('active', 'superseded', 'revoked')",
                           name="ck_tpm_agent_key_state"),
        sa.CheckConstraint("key_version >= 1", name="ck_tpm_agent_key_version"),
        sa.ForeignKeyConstraint(
            ["organization_id", "agent_id"],
            ["agents.organization_id", "agents.id"],
            ondelete="CASCADE",
            name="fk_tpm_agent_key_agent_tenant",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "uq_tpm_agent_keys_one_active",
        "tpm_agent_keys",
        ["organization_id", "agent_id"],
        unique=True,
        postgresql_where=sa.text("key_state = 'active'"),
        sqlite_where=sa.text("key_state = 'active'"),
    )
    op.create_index(
        "ix_tpm_agent_keys_agent_created",
        "tpm_agent_keys",
        ["organization_id", "agent_id", "created_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_tpm_agent_keys_agent_created", table_name="tpm_agent_keys")
    op.drop_index("uq_tpm_agent_keys_one_active", table_name="tpm_agent_keys")
    op.drop_table("tpm_agent_keys")
