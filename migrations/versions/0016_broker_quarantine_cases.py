"""Add durable quarantine cases and single-use release authorization receipts."""
import sqlalchemy as sa
from alembic import op

revision = "0016_broker_quarantine_cases"
down_revision = "0015_scoped_broker_nonces"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_unique_constraint(
        "uq_broker_recovery_evidence_tenant_job_id",
        "broker_recovery_evidence",
        ["tenant_id", "job_id", "id"],
    )
    op.create_table(
        "broker_quarantine_cases",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("job_id", sa.Uuid(), nullable=False),
        sa.Column("launch_attempt_id", sa.Uuid(), nullable=False),
        sa.Column("host_ref", sa.String(length=160), nullable=False),
        sa.Column("evidence_record_id", sa.Uuid(), nullable=False),
        sa.Column("evidence_hash", sa.String(length=64), nullable=False),
        sa.Column("reason_code", sa.String(length=80), nullable=False),
        sa.Column("idempotency_key", sa.Uuid(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("release_authorization_id", sa.Uuid(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("released_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "status IN ('active', 'released')",
            name="ck_broker_quarantine_case_status",
        ),
        sa.CheckConstraint(
            "length(evidence_hash) = 64",
            name="ck_broker_quarantine_evidence_hash",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "job_id"],
            ["broker_jobs.tenant_id", "broker_jobs.id"],
            name="fk_broker_quarantine_case_tenant_job",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "job_id", "evidence_record_id"],
            [
                "broker_recovery_evidence.tenant_id",
                "broker_recovery_evidence.job_id",
                "broker_recovery_evidence.id",
            ],
            name="fk_broker_quarantine_case_tenant_job_evidence",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "tenant_id", "id", name="uq_broker_quarantine_case_tenant_id"
        ),
        sa.UniqueConstraint(
            "tenant_id", "job_id", "launch_attempt_id",
            name="uq_broker_quarantine_case_attempt",
        ),
        sa.UniqueConstraint(
            "tenant_id", "idempotency_key",
            name="uq_broker_quarantine_case_idempotency",
        ),
    )
    op.create_index(
        "ix_broker_quarantine_case_host_status",
        "broker_quarantine_cases",
        ["host_ref", "status"],
    )
    op.create_table(
        "broker_quarantine_release_authorizations",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("authorization_id", sa.Uuid(), nullable=False),
        sa.Column("approver_id", sa.Uuid(), nullable=False),
        sa.Column("authorization_evidence_ref", sa.String(length=160), nullable=False),
        sa.Column("evidence_hash", sa.String(length=64), nullable=False),
        sa.Column("proof_hash", sa.String(length=64), nullable=False),
        sa.Column("authorized_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "length(evidence_hash) = 64 AND length(proof_hash) = 64",
            name="ck_broker_quarantine_authorization_hashes",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "case_id"],
            ["broker_quarantine_cases.tenant_id", "broker_quarantine_cases.id"],
            name="fk_broker_quarantine_authorization_case",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "authorization_id", name="uq_broker_quarantine_authorization_id"
        ),
    )
    op.create_index(
        "ix_broker_quarantine_authorization_expiry",
        "broker_quarantine_release_authorizations",
        ["expires_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_broker_quarantine_authorization_expiry",
        table_name="broker_quarantine_release_authorizations",
    )
    op.drop_table("broker_quarantine_release_authorizations")
    op.drop_index(
        "ix_broker_quarantine_case_host_status",
        table_name="broker_quarantine_cases",
    )
    op.drop_table("broker_quarantine_cases")
    op.drop_constraint(
        "uq_broker_recovery_evidence_tenant_job_id",
        "broker_recovery_evidence",
        type_="unique",
    )
