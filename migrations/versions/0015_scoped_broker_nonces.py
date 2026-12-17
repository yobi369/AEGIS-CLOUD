"""Namespace broker replay nonces by tenant or host attestation scope."""

import sqlalchemy as sa
from alembic import op

revision = "0015_scoped_broker_nonces"
down_revision = "0014_broker_auth_keys"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "broker_authorization_nonces",
        sa.Column(
            "scope_id",
            sa.String(length=160),
            nullable=False,
            server_default="legacy-global",
        ),
    )
    op.drop_constraint(
        "broker_authorization_nonces_pkey",
        "broker_authorization_nonces",
        type_="primary",
    )
    op.create_primary_key(
        "broker_authorization_nonces_pkey",
        "broker_authorization_nonces",
        ["scope_id", "key_id", "nonce"],
    )
    op.alter_column(
        "broker_authorization_nonces",
        "scope_id",
        server_default=None,
    )


def downgrade() -> None:
    op.drop_constraint(
        "broker_authorization_nonces_pkey",
        "broker_authorization_nonces",
        type_="primary",
    )
    op.create_primary_key(
        "broker_authorization_nonces_pkey",
        "broker_authorization_nonces",
        ["key_id", "nonce"],
    )
    op.drop_column("broker_authorization_nonces", "scope_id")
