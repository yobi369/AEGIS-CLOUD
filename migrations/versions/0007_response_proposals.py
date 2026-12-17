"""Add tenant-scoped, human-governed response proposals."""
import sqlalchemy as sa
from alembic import op

revision = "0007_response_proposals"
down_revision = "0006_incident_lifecycle"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "response_proposals",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("incident_id", sa.Uuid(), nullable=False),
        sa.Column("agent_id", sa.Uuid(), nullable=False),
        sa.Column("action", sa.String(length=40), nullable=False),
        sa.Column("rationale", sa.String(length=1000), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("requested_by", sa.Uuid(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("decided_by", sa.Uuid(), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decision_note", sa.String(length=2000), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("action = 'agent.revoke'", name="ck_proposal_action"),
        sa.CheckConstraint(
            "status IN ('proposed', 'approved', 'rejected', 'expired')",
            name="ck_proposal_status",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "incident_id"],
            ["incidents.organization_id", "incidents.id"],
            ondelete="CASCADE",
            name="fk_proposal_incident_tenant",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "agent_id"],
            ["agents.organization_id", "agents.id"],
            ondelete="CASCADE",
            name="fk_proposal_agent_tenant",
        ),
        sa.ForeignKeyConstraint(
            ["requested_by"], ["operators.id"], ondelete="RESTRICT",
            name="fk_proposal_requester",
        ),
        sa.ForeignKeyConstraint(
            ["decided_by"], ["operators.id"], ondelete="SET NULL",
            name="fk_proposal_decider",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("organization_id", "id", name="uq_proposal_org_id"),
    )
    op.create_index(
        "ix_proposals_org_incident",
        "response_proposals",
        ["organization_id", "incident_id"],
    )
    op.create_index(
        "ix_proposals_org_status_expiry",
        "response_proposals",
        ["organization_id", "status", "expires_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_proposals_org_status_expiry", table_name="response_proposals")
    op.drop_index("ix_proposals_org_incident", table_name="response_proposals")
    op.drop_table("response_proposals")
