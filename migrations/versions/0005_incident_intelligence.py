"""Create tenant-scoped incidents and alert associations."""

import sqlalchemy as sa
from alembic import op

revision = "0005_incident_intelligence"
down_revision = "0004_alert_lifecycle"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_unique_constraint(
        "uq_alert_org_id", "security_alerts", ["organization_id", "id"]
    )
    op.create_table(
        "incidents",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("summary", sa.String(1000), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("confidence", sa.String(24), nullable=False),
        sa.Column("status", sa.String(24), server_default="open", nullable=False),
        sa.Column("correlation_window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("correlation_window_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "severity IN ('low', 'medium', 'high', 'critical')",
            name="ck_incident_severity",
        ),
        sa.CheckConstraint(
            "status IN ('open', 'investigating', 'resolved')",
            name="ck_incident_status",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"], ["organizations.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("organization_id", "id", name="uq_incident_org_id"),
        sa.UniqueConstraint(
            "organization_id", "fingerprint", name="uq_incident_org_fingerprint"
        ),
    )
    op.create_index(
        "ix_incidents_org_status_last_seen",
        "incidents",
        ["organization_id", "status", "last_seen"],
    )
    op.create_table(
        "incident_alert_links",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("incident_id", sa.Uuid(), nullable=False),
        sa.Column("alert_id", sa.Uuid(), nullable=False),
        sa.Column("linked_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["organization_id", "incident_id"],
            ["incidents.organization_id", "incidents.id"],
            ondelete="CASCADE",
            name="fk_incident_link_incident_tenant",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "alert_id"],
            ["security_alerts.organization_id", "security_alerts.id"],
            ondelete="CASCADE",
            name="fk_incident_link_alert_tenant",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("incident_id", "alert_id", name="uq_incident_alert_link"),
    )
    op.create_index(
        "ix_incident_links_org_alert",
        "incident_alert_links",
        ["organization_id", "alert_id"],
    )


def downgrade() -> None:
    op.drop_index("ix_incident_links_org_alert", table_name="incident_alert_links")
    op.drop_table("incident_alert_links")
    op.drop_index("ix_incidents_org_status_last_seen", table_name="incidents")
    op.drop_table("incidents")
    op.drop_constraint("uq_alert_org_id", "security_alerts", type_="unique")
