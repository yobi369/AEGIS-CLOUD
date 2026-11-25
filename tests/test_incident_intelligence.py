from datetime import UTC, datetime, timedelta
from uuid import uuid4

from aegis_cloud.models import (
    Agent,
    AuditRecord,
    Incident,
    IncidentAlertLink,
    Operator,
    Organization,
    OrganizationMembership,
    SecurityAlert,
    TelemetryEvent,
)
from aegis_cloud.security import AuthenticatedOperator
from aegis_cloud.services import (
    correlate_tenant_incident,
    get_incident,
    list_incidents,
)


def test_correlates_alerts_across_agents_and_is_idempotent(db_session):
    organization = Organization(name="Incident tenant")
    db_session.add(organization)
    db_session.flush()
    agent_one = Agent(
        organization_id=organization.id,
        name="edge-one",
        token_hash="a" * 64,
    )
    agent_two = Agent(
        organization_id=organization.id,
        name="edge-two",
        token_hash="b" * 64,
    )
    operator_record = Operator(
        email="incident-admin@example.test",
        display_name="Incident Admin",
        token_hash="c" * 64,
    )
    db_session.add_all([agent_one, agent_two, operator_record])
    db_session.flush()
    db_session.add(
        OrganizationMembership(
            organization_id=organization.id,
            operator_id=operator_record.id,
            role="admin",
        )
    )

    now = datetime.now(UTC).replace(second=0, microsecond=0)
    event_one_id = uuid4()
    event_two_id = uuid4()
    db_session.add_all(
        [
            TelemetryEvent(
                organization_id=organization.id,
                agent_id=agent_one.id,
                event_id=event_one_id,
                schema_version=1,
                event_type="auth.login.failed",
                occurred_at=now,
                payload={"source_ip": "203.0.113.10"},
            ),
            TelemetryEvent(
                organization_id=organization.id,
                agent_id=agent_two.id,
                event_id=event_two_id,
                schema_version=1,
                event_type="auth.login.failed",
                occurred_at=now + timedelta(minutes=2),
                payload={"source_ip": "203.0.113.20"},
            ),
        ]
    )
    alerts = [
        SecurityAlert(
            organization_id=organization.id,
            fingerprint=f"fingerprint-{index}",
            rule_id="AUTH-001",
            rule_name="Repeated failed authentication",
            severity="medium",
            confidence="moderate",
            summary="Repeated failed authentication attempts",
            status="open",
            first_seen=now + timedelta(minutes=index * 2),
            last_seen=now + timedelta(minutes=index * 2),
            evidence_event_ids=[str(event_id)],
            evidence_count=1,
        )
        for index, event_id in enumerate((event_one_id, event_two_id))
    ]
    db_session.add_all(alerts)
    db_session.commit()

    incident = correlate_tenant_incident(
        db_session,
        organization.id,
        window_end=now + timedelta(minutes=4),
        actor_id=agent_one.id,
    )
    assert incident is not None
    assert incident.confidence == "low"
    assert incident.severity == "medium"
    assert "do not establish common causation" in incident.summary

    second_call = correlate_tenant_incident(
        db_session,
        organization.id,
        window_end=now + timedelta(minutes=5),
        actor_id=agent_one.id,
    )
    assert second_call.id == incident.id
    assert db_session.query(Incident).count() == 1
    assert db_session.query(IncidentAlertLink).count() == 2
    audit = db_session.query(AuditRecord).filter_by(
        action="incident.correlated"
    ).one()
    assert audit.target_id == incident.id
    assert audit.details["agent_count"] == 2

    operator = AuthenticatedOperator(
        operator_id=operator_record.id,
        organization_id=organization.id,
        role="admin",
    )
    items, total = list_incidents(db_session, operator)
    loaded, alert_ids = get_incident(db_session, operator, incident.id)
    assert total == 1
    assert items[0].id == incident.id
    assert loaded.id == incident.id
    assert set(alert_ids) == {alert.id for alert in alerts}


def test_does_not_create_incident_for_single_alert_or_single_agent(db_session):
    organization = Organization(name="No incident tenant")
    db_session.add(organization)
    db_session.flush()
    agent = Agent(
        organization_id=organization.id,
        name="single-edge",
        token_hash="d" * 64,
    )
    db_session.add(agent)
    db_session.flush()
    now = datetime.now(UTC).replace(second=0, microsecond=0)
    event_ids = [uuid4(), uuid4()]
    db_session.add_all(
        [
            TelemetryEvent(
                organization_id=organization.id,
                agent_id=agent.id,
                event_id=event_id,
                schema_version=1,
                event_type="auth.login.failed",
                occurred_at=now + timedelta(minutes=index),
                payload={"source_ip": f"203.0.113.{index + 30}"},
            )
            for index, event_id in enumerate(event_ids)
        ]
    )
    db_session.add_all(
        [
            SecurityAlert(
                organization_id=organization.id,
                fingerprint=f"single-agent-{index}",
                rule_id="AUTH-001",
                rule_name="Repeated failed authentication",
                severity="medium",
                confidence="moderate",
                summary="Repeated failed authentication attempts",
                status="open",
                first_seen=now + timedelta(minutes=index),
                last_seen=now + timedelta(minutes=index),
                evidence_event_ids=[str(event_id)],
                evidence_count=1,
            )
            for index, event_id in enumerate(event_ids)
        ]
    )
    db_session.commit()

    result = correlate_tenant_incident(
        db_session,
        organization.id,
        window_end=now + timedelta(minutes=3),
        actor_id=agent.id,
    )
    assert result is None
    assert db_session.query(Incident).count() == 0
