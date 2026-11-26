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
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with factory() as session:
        yield session
    Base.metadata.drop_all(engine)
    engine.dispose()
