"""Create tenant-scoped immutable broker authorization public-key registry."""

import sqlalchemy as sa
from alembic import op

revision = "0014_broker_auth_keys"
down_revision = "0013_proposal_req_binding"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "broker_authorization_keys",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("key_id", sa.String(length=120), nullable=False),
        sa.Column("audience", sa.String(length=120), nullable=False),
        sa.Column("public_key", sa.LargeBinary(), nullable=False),
        sa.Column("valid_from", sa.DateTime(timezone=True), nullable=False),
        sa.Column("valid_until", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_by", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "length(public_key) = 32",
            name="ck_broker_authorization_key_ed25519_length",
        ),
        sa.CheckConstraint(
            "valid_until > valid_from",
            name="ck_broker_authorization_key_validity",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["organizations.id"],
            name="fk_broker_authorization_key_tenant",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "created_by"],
            ["organization_memberships.organization_id", "organization_memberships.operator_id"],
            name="fk_broker_authorization_key_creator_membership",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_broker_authorization_keys_tenant_key",
        "broker_authorization_keys",
        ["tenant_id", "key_id"],
        unique=True,
    )
    op.create_index(
        "ix_broker_authorization_keys_tenant_audience",
        "broker_authorization_keys",
        ["tenant_id", "audience", "revoked_at"],
    )
    op.execute(
        """
        CREATE FUNCTION enforce_broker_authorization_key_immutable()
        RETURNS trigger AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'broker authorization keys cannot be deleted';
            END IF;
            IF OLD.id IS DISTINCT FROM NEW.id
               OR OLD.tenant_id IS DISTINCT FROM NEW.tenant_id
               OR OLD.key_id IS DISTINCT FROM NEW.key_id
               OR OLD.audience IS DISTINCT FROM NEW.audience
               OR OLD.public_key IS DISTINCT FROM NEW.public_key
               OR OLD.valid_from IS DISTINCT FROM NEW.valid_from
               OR OLD.valid_until IS DISTINCT FROM NEW.valid_until
               OR OLD.created_by IS DISTINCT FROM NEW.created_by
               OR OLD.created_at IS DISTINCT FROM NEW.created_at THEN
                RAISE EXCEPTION 'broker authorization key material is immutable';
            END IF;
            IF OLD.revoked_at IS NOT NULL
               AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
                RAISE EXCEPTION 'broker authorization key revocation is irreversible';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_broker_authorization_keys_immutable
        BEFORE UPDATE OR DELETE ON broker_authorization_keys
        FOR EACH ROW EXECUTE FUNCTION enforce_broker_authorization_key_immutable();
        """
    )


def downgrade() -> None:
    op.execute(
        "DROP TRIGGER IF EXISTS trg_broker_authorization_keys_immutable "
        "ON broker_authorization_keys"
    )
    op.execute("DROP FUNCTION IF EXISTS enforce_broker_authorization_key_immutable()")
    op.drop_index(
        "ix_broker_authorization_keys_tenant_audience",
        table_name="broker_authorization_keys",
    )
    op.drop_index(
        "ix_broker_authorization_keys_tenant_key",
        table_name="broker_authorization_keys",
    )
    op.drop_table("broker_authorization_keys")
