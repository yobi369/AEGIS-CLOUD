from uuid import uuid4

import pytest

from aegis_cloud.models import (
    AuditRecord,
    Incident,
    Operator,
    Organization,
    OrganizationMembership,
    utc_now,
)
from aegis_cloud.security import AuthenticatedOperator
from aegis_cloud.services import (
    IncidentAssigneeNotFound,
    IncidentNotFound,
    IncidentStateConflict,
    acknowledge_incident,
    add_incident_investigation_note,
    assign_incident,
    resolve_incident,
)


def setup_incident(session):
    org = Organization(name="Incident tenant")
    foreign_org = Organization(name="Foreign tenant")
    analyst = Operator(
        email=f"{uuid4()}@example.test",
        display_name="Analyst",
        token_hash="a" * 64,
    )
    foreign = Operator(
        email=f"{uuid4()}@example.test",
        display_name="Foreign",
        token_hash="b" * 64,
    )
    session.add_all([org, foreign_org, analyst, foreign])
    session.flush()
    session.add_all(
        [
            OrganizationMembership(
                organization_id=org.id,
                operator_id=analyst.id,
                role="security_operator",
            ),
            OrganizationMembership(
                organization_id=foreign_org.id,
                operator_id=foreign.id,
                role="security_operator",
            ),
        ]
    )
    now = utc_now()
    incident = Incident(
        organization_id=org.id,
        fingerprint="f" * 64,
        title="Cross-agent cluster",
        summary="Low-confidence candidate.",
        severity="medium",
        confidence="low",
        status="open",
        correlation_window_start=now,
        correlation_window_end=now,
        first_seen=now,
        last_seen=now,
    )
    session.add(incident)
    session.commit()
    identity = AuthenticatedOperator(
        operator_id=analyst.id,
        organization_id=org.id,
        role="security_operator",
    )
    return incident, analyst, foreign, identity


def test_incident_lifecycle_and_audit(db_session):
    incident, analyst, _foreign, identity = setup_incident(db_session)
    acknowledged = acknowledge_incident(
        db_session, identity, incident.id, note="Started"
    )
    assert acknowledged.status == "investigating"
    note = add_incident_investigation_note(
        db_session, identity, incident.id, "Compare evidence"
    )
    assert note.action == "incident.note.added"
    assigned = assign_incident(db_session, identity, incident.id, analyst.id)
    assert assigned.assigned_operator_id == analyst.id
    resolved = resolve_incident(
        db_session, identity, incident.id,
        "Investigation completed; no active threat.",
    )
    assert resolved.status == "resolved"
    assert resolved.resolved_at is not None
    records = db_session.query(AuditRecord).filter_by(target_id=incident.id).all()
    assert {record.action for record in records} == {
        "incident.acknowledged",
        "incident.note.added",
        "incident.assigned",
        "incident.resolved",
    }
    assert all(record.actor_id == identity.operator_id for record in records)


def test_incident_lifecycle_rejects_invalid_and_cross_tenant_actions(db_session):
    incident, _analyst, foreign, identity = setup_incident(db_session)
    with pytest.raises(IncidentStateConflict):
        resolve_incident(db_session, identity, incident.id, "Premature resolution.")
    with pytest.raises(IncidentAssigneeNotFound):
        assign_incident(db_session, identity, incident.id, foreign.id)
    foreign_identity = AuthenticatedOperator(uuid4(), uuid4(), "security_operator")
    with pytest.raises(IncidentNotFound):
        acknowledge_incident(db_session, foreign_identity, incident.id)
    assert incident.status == "open"
    assert db_session.query(AuditRecord).count() == 0


def test_resolved_incident_rejects_additional_notes(db_session):
    incident, _analyst, _foreign, identity = setup_incident(db_session)
    acknowledge_incident(db_session, identity, incident.id)
    resolve_incident(
        db_session, identity, incident.id, "Investigation completed successfully."
    )
    with pytest.raises(IncidentStateConflict):
        add_incident_investigation_note(
            db_session, identity, incident.id, "Late note"
        )
