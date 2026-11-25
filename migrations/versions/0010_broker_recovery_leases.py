"""Add fenced broker recovery leases."""
import sqlalchemy as sa
from alembic import op

revision = "0010_broker_recovery_leases"
down_revision = "0009_broker_job_events"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "broker_recovery_leases",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("job_id", sa.Uuid(), nullable=False),
        sa.Column("owner_id", sa.Uuid(), nullable=False),
        sa.Column("fencing_token", sa.Integer(), nullable=False),
        sa.Column("acquired_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "fencing_token > 0", name="ck_broker_recovery_fencing_positive"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "job_id"],
            ["broker_jobs.tenant_id", "broker_jobs.id"],
            ondelete="CASCADE",
            name="fk_broker_recovery_lease_tenant_job",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "tenant_id", "job_id", name="uq_broker_recovery_lease_job"
        ),
    )
    op.create_index(
        "ix_broker_recovery_lease_expiry",
        "broker_recovery_leases",
        ["expires_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_broker_recovery_lease_expiry", table_name="broker_recovery_leases")
    op.drop_table("broker_recovery_leases")
