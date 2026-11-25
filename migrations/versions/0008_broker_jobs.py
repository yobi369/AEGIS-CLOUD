"""Persist tenant-scoped broker jobs with durable idempotency and CAS revisions."""
import sqlalchemy as sa
from alembic import op

revision = "0008_broker_jobs"
down_revision = "0007_response_proposals"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "broker_jobs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("idempotency_key", sa.Uuid(), nullable=False),
        sa.Column("request_id", sa.Uuid(), nullable=False),
        sa.Column("request_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("state", sa.String(length=20), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "state IN ('accepted', 'queued', 'starting', 'running', 'succeeded', "
            "'failed', 'timed_out', 'terminating', 'terminated', 'indeterminate')",
            name="ck_broker_job_state",
        ),
        sa.CheckConstraint("revision >= 0", name="ck_broker_job_revision_nonnegative"),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["organizations.id"], ondelete="CASCADE",
            name="fk_broker_job_tenant",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "tenant_id", "idempotency_key", name="uq_broker_job_tenant_idempotency"
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_broker_job_tenant_id"),
    )
    op.create_index(
        "ix_broker_jobs_tenant_state_created",
        "broker_jobs",
        ["tenant_id", "state", "created_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_broker_jobs_tenant_state_created", table_name="broker_jobs")
    op.drop_table("broker_jobs")
