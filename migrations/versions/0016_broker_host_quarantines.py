"""Add durable host-wide broker quarantine state."""

import sqlalchemy as sa
from alembic import op

revision = "0016_broker_host_quarantines"
down_revision = "0015_scoped_broker_nonces"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "broker_host_quarantines",
        sa.Column("host_ref", sa.String(length=160), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("job_id", sa.Uuid(), nullable=False),
        sa.Column("launch_attempt_id", sa.Uuid(), nullable=False),
        sa.Column("reason_code", sa.String(length=48), nullable=False),
        sa.Column("evidence_hash", sa.String(length=64), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("quarantined_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("cleared_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cleared_by", sa.Uuid(), nullable=True),
        sa.Column("clearance_ref", sa.String(length=160), nullable=True),
        sa.Column("clearance_evidence_hash", sa.String(length=64), nullable=True),
        sa.CheckConstraint(
            "host_ref ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,159}$'",
            name="ck_broker_host_quarantine_host_ref",
        ),
        sa.CheckConstraint(
            "status IN ('quarantined', 'cleared')",
            name="ck_broker_host_quarantine_status",
        ),
        sa.CheckConstraint(
            "reason_code IN ('inventory_incomplete', 'ownership_ambiguous', "
            "'active_resources_observed', 'observer_untrusted', "
            "'evidence_integrity_failure', 'teardown_unverified', "
            "'operator_review_required')",
            name="ck_broker_host_quarantine_reason",
        ),
        sa.CheckConstraint(
            "evidence_hash IS NULL OR evidence_hash ~ '^[a-f0-9]{64}$'",
            name="ck_broker_host_quarantine_evidence_hash",
        ),
        sa.CheckConstraint(
            "clearance_evidence_hash IS NULL OR clearance_evidence_hash ~ '^[a-f0-9]{64}$'",
            name="ck_broker_host_quarantine_clearance_hash",
        ),
        sa.CheckConstraint(
            "(status = 'quarantined' AND cleared_at IS NULL AND cleared_by IS NULL "
            "AND clearance_ref IS NULL AND clearance_evidence_hash IS NULL) OR "
            "(status = 'cleared' AND cleared_at IS NOT NULL AND cleared_by IS NOT NULL "
            "AND clearance_ref IS NOT NULL AND clearance_evidence_hash IS NOT NULL)",
            name="ck_broker_host_quarantine_clearance_state",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "job_id"],
            ["broker_jobs.tenant_id", "broker_jobs.id"],
            ondelete="RESTRICT",
            name="fk_broker_host_quarantine_tenant_job",
        ),
        sa.PrimaryKeyConstraint("host_ref"),
    )
    op.create_index(
        "ix_broker_host_quarantines_status_observed",
        "broker_host_quarantines",
        ["status", "last_observed_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_broker_host_quarantines_status_observed",
        table_name="broker_host_quarantines",
    )
    op.drop_table("broker_host_quarantines")
