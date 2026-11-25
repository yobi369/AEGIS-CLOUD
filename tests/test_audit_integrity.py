"""PostgreSQL append-only audit behavior tests."""

from datetime import UTC, datetime
from uuid import uuid4

import pytest
from sqlalchemy import select
from sqlalchemy.exc import DBAPIError

from aegis_cloud.models import AuditRecord, Organization


def test_audit_records_reject_update_and_delete(db_session):
    if db_session.bind.dialect.name != "postgresql":
        pytest.skip("append-only trigger is PostgreSQL-specific")

    organization = Organization(name="Audit Guard Tenant")
    db_session.add(organization)
    db_session.flush()
    record = AuditRecord(
        organization_id=organization.id,
        actor_type="agent",
        actor_id=uuid4(),
        action="telemetry.accepted",
        target_id=uuid4(),
        details={"source": "test"},
        created_at=datetime.now(UTC),
    )
    db_session.add(record)
    db_session.commit()
    record_id = record.id

    with pytest.raises(DBAPIError, match="append-only"):
        db_session.execute(
            AuditRecord.__table__.update()
            .where(AuditRecord.id == record_id)
            .values(action="tampered")
        )
        db_session.commit()
    db_session.rollback()

    with pytest.raises(DBAPIError, match="append-only"):
        db_session.execute(
            AuditRecord.__table__.delete().where(AuditRecord.id == record_id)
        )
        db_session.commit()
    db_session.rollback()

    assert db_session.scalar(
        select(AuditRecord.action).where(AuditRecord.id == record_id)
    ) == "telemetry.accepted"
