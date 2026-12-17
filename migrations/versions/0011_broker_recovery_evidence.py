"""Add hash-chained append-only broker recovery evidence."""
import sqlalchemy as sa
from alembic import op

revision = "0011_broker_recovery_evidence"
down_revision = "0010_broker_recovery_leases"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "broker_recovery_evidence",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("job_id", sa.Uuid(), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("evidence_key", sa.Uuid(), nullable=False),
        sa.Column("evidence_type", sa.String(length=40), nullable=False),
        sa.Column("launch_attempt_id", sa.Uuid(), nullable=True),
        sa.Column("source_ref", sa.String(length=160), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("evidence_data", sa.JSON(), nullable=False),
        sa.Column("previous_hash", sa.String(length=64), nullable=False),
        sa.Column("record_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("sequence > 0", name="ck_broker_recovery_evidence_sequence_positive"),
        sa.CheckConstraint(
            "length(previous_hash) = 64 AND length(record_hash) = 64",
            name="ck_broker_recovery_evidence_hash_lengths",
        ),
        sa.CheckConstraint(
            "evidence_type IN ('host_observation', 'resource_inventory', "
            "'terminal_confirmation', 'artifact_integrity', 'operator_attestation')",
            name="ck_broker_recovery_evidence_type",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "job_id"],
            ["broker_jobs.tenant_id", "broker_jobs.id"],
            name="fk_broker_recovery_evidence_tenant_job",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "tenant_id", "job_id", "sequence",
            name="uq_broker_recovery_evidence_sequence",
        ),
        sa.UniqueConstraint(
            "tenant_id", "job_id", "evidence_key",
            name="uq_broker_recovery_evidence_key",
        ),
    )
    op.create_index(
        "ix_broker_recovery_evidence_tenant_job_time",
        "broker_recovery_evidence",
        ["tenant_id", "job_id", "observed_at"],
    )
    op.execute(
        """
        CREATE FUNCTION reject_broker_recovery_evidence_mutation()
        RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'broker recovery evidence is append-only';
        END;
        $$ LANGUAGE plpgsql;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_broker_recovery_evidence_immutable
        BEFORE UPDATE OR DELETE ON broker_recovery_evidence
        FOR EACH ROW EXECUTE FUNCTION reject_broker_recovery_evidence_mutation();
        """
    )


def downgrade() -> None:
    op.execute(
        "DROP TRIGGER IF EXISTS trg_broker_recovery_evidence_immutable "
        "ON broker_recovery_evidence"
    )
    op.execute("DROP FUNCTION IF EXISTS reject_broker_recovery_evidence_mutation()")
    op.drop_index(
        "ix_broker_recovery_evidence_tenant_job_time",
        table_name="broker_recovery_evidence",
    )
    op.drop_table("broker_recovery_evidence")
