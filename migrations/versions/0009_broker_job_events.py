"""Add append-only broker dispatch-intent event ledger."""
import sqlalchemy as sa
from alembic import op

revision = "0009_broker_job_events"
down_revision = "0008_broker_jobs"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "broker_job_events",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("job_id", sa.Uuid(), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("event_key", sa.Uuid(), nullable=False),
        sa.Column("event_type", sa.String(length=40), nullable=False),
        sa.Column("job_revision", sa.Integer(), nullable=False),
        sa.Column("launch_attempt_id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("sequence > 0", name="ck_broker_event_sequence_positive"),
        sa.CheckConstraint(
            "event_type IN ('dispatch_intent_recorded')",
            name="ck_broker_event_type",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "job_id"],
            ["broker_jobs.tenant_id", "broker_jobs.id"],
            ondelete="CASCADE",
            name="fk_broker_job_event_tenant_job",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "tenant_id", "job_id", "sequence", name="uq_broker_event_sequence"
        ),
        sa.UniqueConstraint(
            "tenant_id", "job_id", "event_key", name="uq_broker_event_key"
        ),
    )
    op.create_index(
        "ix_broker_job_events_tenant_job_time",
        "broker_job_events",
        ["tenant_id", "job_id", "created_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_broker_job_events_tenant_job_time", table_name="broker_job_events")
    op.drop_table("broker_job_events")
