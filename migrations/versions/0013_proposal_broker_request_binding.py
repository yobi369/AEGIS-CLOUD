"""Bind approved response proposals to one broker request and policy version."""

import sqlalchemy as sa
from alembic import op

revision = "0013_proposal_broker_request_binding"
down_revision = "0012_broker_authorization_nonces"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "response_proposals",
        sa.Column(
            "request_id",
            sa.Uuid(),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
    )
    op.add_column(
        "response_proposals",
        sa.Column(
            "policy_version",
            sa.String(length=80),
            nullable=False,
            server_default="policy-v1",
        ),
    )
    op.create_unique_constraint(
        "uq_response_proposals_request_id",
        "response_proposals",
        ["request_id"],
    )
    op.alter_column("response_proposals", "request_id", server_default=None)
    op.alter_column("response_proposals", "policy_version", server_default=None)


def downgrade() -> None:
    op.drop_constraint(
        "uq_response_proposals_request_id",
        "response_proposals",
        type_="unique",
    )
    op.drop_column("response_proposals", "policy_version")
    op.drop_column("response_proposals", "request_id")
