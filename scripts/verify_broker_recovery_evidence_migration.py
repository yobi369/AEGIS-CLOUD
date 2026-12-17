"""Verify the broker recovery evidence Alembic migration on PostgreSQL."""

import os
import sys

from sqlalchemy import create_engine, text


def main() -> int:
    database_url = os.environ.get("AEGIS_DATABASE_URL")
    if not database_url:
        raise SystemExit("AEGIS_DATABASE_URL is required")

    engine = create_engine(database_url)
    checks = {
        "migration_head": """
            SELECT version_num = '0016_broker_quarantine_cases'
            FROM alembic_version
        """,
        "broker_authorization_key_table": """
            SELECT to_regclass('public.broker_authorization_keys') IS NOT NULL
        """,
        "broker_authorization_key_immutable_trigger": """
            SELECT EXISTS (
                SELECT 1
                FROM pg_trigger AS trigger
                JOIN pg_class AS relation ON relation.oid = trigger.tgrelid
                WHERE trigger.tgname = 'trg_broker_authorization_keys_immutable'
                  AND relation.relname = 'broker_authorization_keys'
                  AND NOT trigger.tgisinternal
                  AND trigger.tgenabled = 'O'
            )
        """,
        "broker_authorization_key_creator_tenant_fk": """
            SELECT EXISTS (
                SELECT 1 FROM pg_constraint
                WHERE conname = 'fk_broker_authorization_key_creator_membership'
                  AND conrelid = 'public.broker_authorization_keys'::regclass
                  AND contype = 'f'
            )
        """,
        "broker_authorization_key_public_key_constraint": """
            SELECT EXISTS (
                SELECT 1 FROM pg_constraint
                WHERE conname = 'ck_broker_authorization_key_ed25519_length'
                  AND conrelid = 'public.broker_authorization_keys'::regclass
            )
        """,
        "proposal_request_binding_columns": """
            SELECT
                EXISTS (
                    SELECT 1 FROM information_schema.columns
                    WHERE table_schema = 'public'
                      AND table_name = 'response_proposals'
                      AND column_name = 'request_id'
                )
                AND EXISTS (
                    SELECT 1 FROM information_schema.columns
                    WHERE table_schema = 'public'
                      AND table_name = 'response_proposals'
                      AND column_name = 'policy_version'
                )
        """,
        "proposal_request_binding_unique": """
            SELECT EXISTS (
                SELECT 1 FROM pg_constraint
                WHERE conname = 'uq_response_proposals_request_id'
                  AND conrelid = 'public.response_proposals'::regclass
                  AND contype = 'u'
            )
        """,
        "authorization_nonce_table": """
            SELECT to_regclass('public.broker_authorization_nonces') IS NOT NULL
        """,
        "authorization_nonce_primary_key": """
            SELECT EXISTS (
                SELECT 1 FROM pg_constraint
                WHERE conname = 'broker_authorization_nonces_pkey'
                  AND conrelid = 'public.broker_authorization_nonces'::regclass
                  AND contype = 'p'
                  AND pg_get_constraintdef(oid) = 'PRIMARY KEY (scope_id, key_id, nonce)'
            )
        """,
        "authorization_nonce_expiry_index": """
            SELECT EXISTS (
                SELECT 1 FROM pg_indexes
                WHERE schemaname = 'public'
                  AND tablename = 'broker_authorization_nonces'
                  AND indexname = 'ix_broker_authorization_nonces_expires_at'
            )
        """,
        "quarantine_case_table": """
            SELECT to_regclass('public.broker_quarantine_cases') IS NOT NULL
        """,
        "quarantine_release_authorization_table": """
            SELECT to_regclass('public.broker_quarantine_release_authorizations') IS NOT NULL
        """,
        "quarantine_case_attempt_unique": """
            SELECT EXISTS (
                SELECT 1 FROM pg_constraint
                WHERE conname = 'uq_broker_quarantine_case_attempt'
                  AND conrelid = 'public.broker_quarantine_cases'::regclass
                  AND contype = 'u'
            )
        """,
        "quarantine_case_tenant_job_evidence_foreign_key": """
            SELECT EXISTS (
                SELECT 1 FROM pg_constraint
                WHERE conname = 'fk_broker_quarantine_case_tenant_job_evidence'
                  AND conrelid = 'public.broker_quarantine_cases'::regclass
                  AND contype = 'f'
                  AND pg_get_constraintdef(oid) LIKE
                    'FOREIGN KEY (tenant_id, job_id, evidence_record_id) '
                    'REFERENCES broker_recovery_evidence(tenant_id, job_id, id)%'
            )
        """,
        "evidence_tenant_job_id_unique_constraint": """
            SELECT EXISTS (
                SELECT 1 FROM pg_constraint
                WHERE conname = 'uq_broker_recovery_evidence_tenant_job_id'
                  AND conrelid = 'public.broker_recovery_evidence'::regclass
                  AND contype = 'u'
            )
        """,
        "quarantine_authorization_case_foreign_key": """
            SELECT EXISTS (
                SELECT 1 FROM pg_constraint
                WHERE conname = 'fk_broker_quarantine_authorization_case'
                  AND conrelid = 'public.broker_quarantine_release_authorizations'::regclass
                  AND contype = 'f'
            )
        """,
        "quarantine_authorization_id_unique": """
            SELECT EXISTS (
                SELECT 1 FROM pg_constraint
                WHERE conname = 'uq_broker_quarantine_authorization_id'
                  AND conrelid = 'public.broker_quarantine_release_authorizations'::regclass
                  AND contype = 'u'
            )
        """,
        "evidence_table": """
            SELECT to_regclass('public.broker_recovery_evidence') IS NOT NULL
        """,
        "immutable_trigger": """
            SELECT EXISTS (
                SELECT 1
                FROM pg_trigger AS trigger
                JOIN pg_class AS relation ON relation.oid = trigger.tgrelid
                WHERE trigger.tgname = 'trg_broker_recovery_evidence_immutable'
                  AND relation.relname = 'broker_recovery_evidence'
                  AND NOT trigger.tgisinternal
                  AND trigger.tgenabled = 'O'
            )
        """,
        "trigger_function": """
            SELECT EXISTS (
                SELECT 1
                FROM pg_proc AS procedure
                JOIN pg_namespace AS namespace
                  ON namespace.oid = procedure.pronamespace
                WHERE procedure.proname = 'reject_broker_recovery_evidence_mutation'
                  AND namespace.nspname = 'public'
            )
        """,
        "sequence_unique_constraint": """
            SELECT EXISTS (
                SELECT 1 FROM pg_constraint
                WHERE conname = 'uq_broker_recovery_evidence_sequence'
                  AND conrelid = 'public.broker_recovery_evidence'::regclass
            )
        """,
        "evidence_key_unique_constraint": """
            SELECT EXISTS (
                SELECT 1 FROM pg_constraint
                WHERE conname = 'uq_broker_recovery_evidence_key'
                  AND conrelid = 'public.broker_recovery_evidence'::regclass
            )
        """,
    }

    failures = []
    with engine.connect() as connection:
        for name, statement in checks.items():
            result = connection.execute(text(statement)).scalar_one_or_none()
            passed = bool(result)
            print(f"{'PASS' if passed else 'FAIL'} {name}")
            if not passed:
                failures.append(name)

    engine.dispose()
    if failures:
        print("Migration verification failed: " + ", ".join(failures), file=sys.stderr)
        return 1
    print("AEGIS PostgreSQL migration head and security objects verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
