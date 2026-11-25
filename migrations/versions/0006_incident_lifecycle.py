"""Add analyst ownership and resolution fields to incidents."""

import sqlalchemy as sa
from alembic import op

revision = "0006_incident_lifecycle"
down_revision = "0005_incident_intelligence"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("incidents", sa.Column("assigned_operator_id", sa.Uuid(), nullable=True))
    op.add_column("incidents", sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("incidents", sa.Column("resolution_summary", sa.String(2000), nullable=True))
    op.create_foreign_key(
        "fk_incidents_assigned_operator",
        "incidents",
        "operators",
        ["assigned_operator_id"],
        ["id"],
        ondelete="SET NULL",
    )


def downgrade() -> None:
    op.drop_constraint("fk_incidents_assigned_operator", "incidents", type_="foreignkey")
    op.drop_column("incidents", "resolution_summary")
    op.drop_column("incidents", "resolved_at")
    op.drop_column("incidents", "assigned_operator_id")
