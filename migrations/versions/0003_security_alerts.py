"""Persist tenant-scoped security alerts and their evidence references."""

import sqlalchemy as sa
from alembic import op

revision = "0003_security_alerts"
down_revision = "0002_operator_identity"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "security_alerts",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column("rule_id", sa.String(40), nullable=False),
        sa.Column("rule_name", sa.String(160), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("confidence", sa.String(24), nullable=False),
        sa.Column("summary", sa.String(500), nullable=False),
        sa.Column("status", sa.String(20), nullable=False, server_default="open"),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("evidence_event_ids", sa.JSON(), nullable=False),
        sa.Column("evidence_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "severity IN ('low', 'medium', 'high', 'critical')",
            name="ck_alert_severity",
        ),
        sa.CheckConstraint(
            "status IN ('open', 'acknowledged', 'resolved')",
            name="ck_alert_status",
        ),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("organization_id", "fingerprint", name="uq_alert_org_fingerprint"),
    )
    op.create_index(
        "ix_alerts_org_status_last_seen",
        "security_alerts",
        ["organization_id", "status", "last_seen"],
    )
    op.create_index(
        "ix_events_org_type_occurred",
        "telemetry_events",
        ["organization_id", "event_type", "occurred_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_events_org_type_occurred", table_name="telemetry_events")
    op.drop_index("ix_alerts_org_status_last_seen", table_name="security_alerts")
    op.drop_table("security_alerts")
