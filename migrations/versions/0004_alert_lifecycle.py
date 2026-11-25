"""Add alert assignment and resolution lifecycle fields."""

import sqlalchemy as sa
from alembic import op

revision = "0004_alert_lifecycle"
down_revision = "0003_security_alerts"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "security_alerts",
        sa.Column("assigned_operator_id", sa.Uuid(), nullable=True),
    )
    op.add_column(
        "security_alerts",
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "security_alerts",
        sa.Column("resolution_summary", sa.String(2000), nullable=True),
    )
    op.create_foreign_key(
        "fk_alert_assigned_operator",
        "security_alerts",
        "operators",
        ["assigned_operator_id"],
        ["id"],
        ondelete="SET NULL",
    )


def downgrade() -> None:
    op.drop_constraint(
        "fk_alert_assigned_operator", "security_alerts", type_="foreignkey"
    )
    op.drop_column("security_alerts", "resolution_summary")
    op.drop_column("security_alerts", "resolved_at")
    op.drop_column("security_alerts", "assigned_operator_id")
