import os

import pytest
from sqlalchemy import text
from sqlalchemy.orm import sessionmaker

from aegis_cloud.db import build_engine
from aegis_cloud.models import Base


@pytest.fixture
def db_session():
    database_url = os.environ.get("AEGIS_TEST_DATABASE_URL", "sqlite://")
    engine = build_engine(database_url)
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    if engine.dialect.name == "postgresql":
        with engine.begin() as connection:
            connection.execute(text("""
                CREATE OR REPLACE FUNCTION reject_audit_record_mutation()
                RETURNS trigger
                LANGUAGE plpgsql
                AS 'BEGIN
                    RAISE EXCEPTION ''audit_records is append-only''
                        USING ERRCODE = ''55000'';
                END;'
            """))
            connection.execute(text("""
                CREATE TRIGGER trg_audit_records_append_only
                BEFORE UPDATE OR DELETE ON audit_records
                FOR EACH ROW EXECUTE FUNCTION reject_audit_record_mutation()
            """))
            connection.execute(text("""
                CREATE OR REPLACE FUNCTION reject_broker_recovery_evidence_mutation()
                RETURNS trigger
                LANGUAGE plpgsql
                AS 'BEGIN
                    RAISE EXCEPTION ''broker recovery evidence is append-only''
                        USING ERRCODE = ''55000'';
                END;'
            """))
            connection.execute(text("""
                CREATE TRIGGER trg_broker_recovery_evidence_immutable
                BEFORE UPDATE OR DELETE ON broker_recovery_evidence
                FOR EACH ROW EXECUTE FUNCTION reject_broker_recovery_evidence_mutation()
            """))
            connection.execute(text("""
                CREATE OR REPLACE FUNCTION enforce_broker_authorization_key_immutable()
                RETURNS trigger
                LANGUAGE plpgsql
                AS 'BEGIN
                    IF TG_OP = ''DELETE'' THEN
                        RAISE EXCEPTION ''broker authorization keys cannot be deleted'';
                    END IF;
                    IF OLD.id IS DISTINCT FROM NEW.id
                       OR OLD.tenant_id IS DISTINCT FROM NEW.tenant_id
                       OR OLD.key_id IS DISTINCT FROM NEW.key_id
                       OR OLD.audience IS DISTINCT FROM NEW.audience
                       OR OLD.public_key IS DISTINCT FROM NEW.public_key
                       OR OLD.valid_from IS DISTINCT FROM NEW.valid_from
                       OR OLD.valid_until IS DISTINCT FROM NEW.valid_until
                       OR OLD.created_by IS DISTINCT FROM NEW.created_by
                       OR OLD.created_at IS DISTINCT FROM NEW.created_at THEN
                        RAISE EXCEPTION ''broker authorization key material is immutable'';
                    END IF;
                    IF OLD.revoked_at IS NOT NULL
                       AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
                        RAISE EXCEPTION ''broker authorization key revocation is irreversible'';
                    END IF;
                    RETURN NEW;
                END;'
            """))
            connection.execute(text("""
                CREATE TRIGGER trg_broker_authorization_keys_immutable
                BEFORE UPDATE OR DELETE ON broker_authorization_keys
                FOR EACH ROW EXECUTE FUNCTION enforce_broker_authorization_key_immutable()
            """))
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with factory() as session:
        yield session
    Base.metadata.drop_all(engine)
    engine.dispose()
