"""HTTP authorization and tenant-isolation tests for operator routes."""

import os
import secrets
from datetime import timedelta
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from aegis_cloud.config import Settings
from aegis_cloud.main import create_app
from aegis_cloud.models import (
    Agent,
    AuditRecord,
    Base,
    Incident,
    IncidentAlertLink,
    Operator,
    Organization,
    OrganizationMembership,
    SecurityAlert,
    TelemetryEvent,
    utc_now,
)
from aegis_cloud.security import hash_token


@pytest.fixture
def operator_environment():
    database_url = os.environ.get("AEGIS_TEST_DATABASE_URL", "sqlite://")
    app = create_app(Settings(environment="test", database_url=database_url))
    Base.metadata.drop_all(app.state.engine)
    Base.metadata.create_all(app.state.engine)
    factory = sessionmaker(bind=app.state.engine, expire_on_commit=False)

    with factory() as session:
        org_one = Organization(name="Operator Route Tenant One")
        org_two = Organization(name="Operator Route Tenant Two")
        session.add_all([org_one, org_two])
        session.flush()

        agent_one = Agent(
            organization_id=org_one.id,
            name="tenant-one-agent",
            token_hash=secrets.token_hex(32),
        )
        agent_two = Agent(
            organization_id=org_two.id,
            name="tenant-two-agent",
            token_hash=secrets.token_hex(32),
        )
        agent_one_extra = Agent(
            organization_id=org_one.id,
            name="tenant-one-agent-extra",
            token_hash=secrets.token_hex(32),
        )

        admin_token = secrets.token_urlsafe(32)
        auditor_token = secrets.token_urlsafe(32)
        security_token = secrets.token_urlsafe(32)
        admin = Operator(
            email="route-admin@example.test",
            display_name="Route Admin",
            token_hash=hash_token(admin_token),
        )
        auditor = Operator(
            email="route-auditor@example.test",
            display_name="Route Auditor",
            token_hash=hash_token(auditor_token),
        )
        security_operator = Operator(
            email="route-security@example.test",
            display_name="Route Security",
            token_hash=hash_token(security_token),
        )
        session.add_all([agent_one, agent_two, agent_one_extra, admin, auditor, security_operator])
        session.flush()
        session.add_all(
            [
                OrganizationMembership(
                    organization_id=org_one.id,
                    operator_id=admin.id,
                    role="admin",
                ),
                OrganizationMembership(
                    organization_id=org_one.id,
                    operator_id=auditor.id,
                    role="auditor",
                ),
                OrganizationMembership(
                    organization_id=org_one.id,
                    operator_id=security_operator.id,
                    role="security_operator",
                ),
            ]
        )
        session.commit()
        values = {
            "org_one_id": org_one.id,
            "org_two_id": org_two.id,
            "agent_one_id": agent_one.id,
            "agent_two_id": agent_two.id,
            "agent_one_extra_id": agent_one_extra.id,
            "admin_id": admin.id,
            "admin_token": admin_token,
            "auditor_token": auditor_token,
            "security_token": security_token,
            "security_operator_id": security_operator.id,
        }

    try:
        yield TestClient(app), factory, values
    finally:
        Base.metadata.drop_all(app.state.engine)
        app.state.engine.dispose()


def operator_headers(token, organization_id):
    return {
        "Authorization": f"Bearer {token}",
        "X-AEGIS-Organization": str(organization_id),
    }


def test_agent_revocation_requires_operator_authentication(operator_environment):
    client, _factory, values = operator_environment

    response = client.delete(
        f"/v1/agents/{values['agent_one_id']}",
        headers={"X-AEGIS-Organization": str(values["org_one_id"])},
    )

    assert response.status_code == 401


def test_admin_can_revoke_agent_and_action_is_audited(operator_environment):
    client, factory, values = operator_environment

    response = client.delete(
        f"/v1/agents/{values['agent_one_id']}",
        headers=operator_headers(values["admin_token"], values["org_one_id"]),
    )

    assert response.status_code == 200
    assert response.json() == {
        "revoked": True,
        "agent_id": str(values["agent_one_id"]),
    }
    with factory() as session:
        agent = session.get(Agent, values["agent_one_id"])
        audit = session.scalar(
            select(AuditRecord).where(
                AuditRecord.target_id == values["agent_one_id"]
            )
        )
        assert agent.revoked_at is not None
        assert audit.organization_id == values["org_one_id"]
        assert audit.actor_type == "operator"
        assert audit.actor_id == values["admin_id"]
        assert audit.action == "agent.credential.revoked"


def test_auditor_cannot_revoke_agent(operator_environment):
    client, factory, values = operator_environment

    response = client.delete(
        f"/v1/agents/{values['agent_one_id']}",
        headers=operator_headers(values["auditor_token"], values["org_one_id"]),
    )

    assert response.status_code == 403
    with factory() as session:
        assert session.get(Agent, values["agent_one_id"]).revoked_at is None
        assert session.scalar(select(AuditRecord)) is None


def test_operator_cannot_revoke_agent_in_another_tenant(operator_environment):
    client, factory, values = operator_environment

    response = client.delete(
        f"/v1/agents/{values['agent_two_id']}",
        headers=operator_headers(values["admin_token"], values["org_one_id"]),
    )

    assert response.status_code == 404
    with factory() as session:
        assert session.get(Agent, values["agent_two_id"]).revoked_at is None
        assert session.scalar(select(AuditRecord)) is None


def test_unknown_agent_returns_not_found(operator_environment):
    client, _factory, values = operator_environment

    response = client.delete(
        f"/v1/agents/{uuid4()}",
        headers=operator_headers(values["admin_token"], values["org_one_id"]),
    )

    assert response.status_code == 404


def test_already_revoked_agent_returns_conflict(operator_environment):
    client, factory, values = operator_environment
    with factory() as session:
        agent = session.get(Agent, values["agent_one_id"])
        agent.revoked_at = utc_now()
        session.commit()

    response = client.delete(
        f"/v1/agents/{values['agent_one_id']}",
        headers=operator_headers(values["admin_token"], values["org_one_id"]),
    )

    assert response.status_code == 409



def test_agent_inventory_is_tenant_scoped_and_paginated(operator_environment):
    client, _factory, values = operator_environment
    headers = operator_headers(values["security_token"], values["org_one_id"])

    first = client.get("/v1/agents?limit=1&offset=0", headers=headers)
    second = client.get("/v1/agents?limit=1&offset=1", headers=headers)

    assert first.status_code == 200
    assert second.status_code == 200
    assert first.json()["total"] == 2
    assert second.json()["total"] == 2
    assert first.json()["limit"] == 1
    assert first.json()["offset"] == 0
    assert len(first.json()["items"]) == 1
    assert len(second.json()["items"]) == 1
    returned_ids = {
        first.json()["items"][0]["agent_id"],
        second.json()["items"][0]["agent_id"],
    }
    assert returned_ids == {
        str(values["agent_one_id"]),
        str(values["agent_one_extra_id"]),
    }
    assert "token_hash" not in first.text
    assert "token" not in first.text


def test_auditor_can_read_only_own_tenant_audit_history(operator_environment):
    client, factory, values = operator_environment
    with factory() as session:
        session.add_all(
            [
                AuditRecord(
                    organization_id=values["org_one_id"],
                    actor_type="operator",
                    actor_id=values["admin_id"],
                    action="test.tenant.one",
                    target_id=values["agent_one_id"],
                    details={"scope": "one"},
                ),
                AuditRecord(
                    organization_id=values["org_two_id"],
                    actor_type="system",
                    actor_id=uuid4(),
                    action="test.tenant.two",
                    target_id=values["agent_two_id"],
                    details={"scope": "two"},
                ),
            ]
        )
        session.commit()

    response = client.get(
        "/v1/audit?limit=10&offset=0",
        headers=operator_headers(values["auditor_token"], values["org_one_id"]),
    )

    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 1
    assert len(body["items"]) == 1
    assert body["items"][0]["action"] == "test.tenant.one"
    assert body["items"][0]["details"] == {"scope": "one"}


def test_security_operator_can_read_telemetry_but_auditor_cannot(
    operator_environment,
):
    client, factory, values = operator_environment
    with factory() as session:
        session.add_all(
            [
                TelemetryEvent(
                    organization_id=values["org_one_id"],
                    agent_id=values["agent_one_id"],
                    event_id=uuid4(),
                    schema_version=1,
                    event_type="network.flow.observed",
                    occurred_at=utc_now(),
                    payload={"source": "tenant-one"},
                ),
                TelemetryEvent(
                    organization_id=values["org_two_id"],
                    agent_id=values["agent_two_id"],
                    event_id=uuid4(),
                    schema_version=1,
                    event_type="network.flow.observed",
                    occurred_at=utc_now(),
                    payload={"source": "tenant-two"},
                ),
            ]
        )
        session.commit()

    allowed = client.get(
        "/v1/events?limit=10",
        headers=operator_headers(values["security_token"], values["org_one_id"]),
    )
    denied = client.get(
        "/v1/events",
        headers=operator_headers(values["auditor_token"], values["org_one_id"]),
    )

    assert allowed.status_code == 200
    assert allowed.json()["total"] == 1
    assert allowed.json()["items"][0]["payload"] == {"source": "tenant-one"}
    assert denied.status_code == 403


def test_operator_read_routes_enforce_pagination_bounds(operator_environment):
    client, _factory, values = operator_environment
    headers = operator_headers(values["security_token"], values["org_one_id"])

    too_many = client.get("/v1/agents?limit=101", headers=headers)
    negative_offset = client.get("/v1/audit?offset=-1", headers=headers)

    assert too_many.status_code == 422
    assert negative_offset.status_code == 422



def test_dashboard_overview_aggregates_only_authenticated_tenant(
    operator_environment,
):
    client, factory, values = operator_environment
    with factory() as session:
        tenant_one_event = TelemetryEvent(
            organization_id=values["org_one_id"],
            agent_id=values["agent_one_id"],
            event_id=uuid4(),
            schema_version=1,
            event_type="network.flow.observed",
            occurred_at=utc_now(),
            payload={"sensitive": "must-not-appear-in-dashboard"},
        )
        tenant_two_event = TelemetryEvent(
            organization_id=values["org_two_id"],
            agent_id=values["agent_two_id"],
            event_id=uuid4(),
            schema_version=1,
            event_type="malware.alert",
            occurred_at=utc_now(),
            payload={"tenant": "two"},
        )
        tenant_one_audit = AuditRecord(
            organization_id=values["org_one_id"],
            actor_type="operator",
            actor_id=values["admin_id"],
            action="dashboard.test.activity",
            target_id=values["agent_one_id"],
            details={"internal": "not part of overview"},
        )
        tenant_two_audit = AuditRecord(
            organization_id=values["org_two_id"],
            actor_type="system",
            actor_id=uuid4(),
            action="tenant.two.activity",
            target_id=values["agent_two_id"],
            details={},
        )
        session.add_all(
            [tenant_one_event, tenant_two_event, tenant_one_audit, tenant_two_audit]
        )
        session.get(Agent, values["agent_one_extra_id"]).revoked_at = utc_now()
        session.commit()

    response = client.get(
        "/v1/dashboard/overview",
        headers=operator_headers(values["security_token"], values["org_one_id"]),
    )

    assert response.status_code == 200
    body = response.json()
    assert body["total_agents"] == 2
    assert body["active_agents"] == 1
    assert body["revoked_agents"] == 1
    assert body["total_events"] == 1
    assert body["events_last_24_hours"] == 1
    assert body["total_audit_records"] == 1
    assert len(body["recent_events"]) == 1
    assert body["recent_events"][0]["event_type"] == "network.flow.observed"
    assert len(body["recent_audit_activity"]) == 1
    assert body["recent_audit_activity"][0]["action"] == "dashboard.test.activity"
    assert "sensitive" not in response.text
    assert "tenant.two" not in response.text
    assert "details" not in body["recent_audit_activity"][0]


def test_auditor_cannot_access_dashboard_overview(operator_environment):
    client, _factory, values = operator_environment

    response = client.get(
        "/v1/dashboard/overview",
        headers=operator_headers(values["auditor_token"], values["org_one_id"]),
    )

    assert response.status_code == 403


def test_dashboard_overview_requires_operator_authentication(operator_environment):
    client, _factory, values = operator_environment

    response = client.get(
        "/v1/dashboard/overview",
        headers={"X-AEGIS-Organization": str(values["org_one_id"])},
    )

    assert response.status_code == 401



def test_security_alert_api_is_tenant_scoped_and_permission_gated(operator_environment):
    client, factory, values = operator_environment
    with factory() as session:
        session.add_all([
            SecurityAlert(
                organization_id=values["org_one_id"], fingerprint="a" * 64,
                rule_id="AUTH-001", rule_name="Repeated failed authentication",
                severity="medium", confidence="moderate",
                summary="Five failed authentication attempts in ten minutes",
                status="open", first_seen=utc_now(), last_seen=utc_now(),
                evidence_event_ids=[str(uuid4())], evidence_count=1,
            ),
            SecurityAlert(
                organization_id=values["org_two_id"], fingerprint="b" * 64,
                rule_id="AUTH-001", rule_name="Repeated failed authentication",
                severity="medium", confidence="moderate", summary="Foreign tenant alert",
                status="open", first_seen=utc_now(), last_seen=utc_now(),
                evidence_event_ids=[str(uuid4())], evidence_count=1,
            ),
        ])
        session.commit()

    allowed = client.get(
        "/v1/alerts",
        headers=operator_headers(values["security_token"], values["org_one_id"]),
    )
    denied = client.get(
        "/v1/alerts",
        headers=operator_headers(values["auditor_token"], values["org_one_id"]),
    )

    assert allowed.status_code == 200
    assert allowed.json()["total"] == 1
    assert len(allowed.json()["items"]) == 1
    assert allowed.json()["items"][0]["rule_id"] == "AUTH-001"
    assert allowed.json()["items"][0]["evidence_count"] == 1
    assert "Foreign tenant alert" not in allowed.text
    assert denied.status_code == 403



def test_alert_investigation_lifecycle_is_audited_and_tenant_scoped(
    operator_environment,
):
    client, factory, values = operator_environment
    with factory() as session:
        alert = SecurityAlert(
            organization_id=values["org_one_id"],
            fingerprint="c" * 64,
            rule_id="AUTH-001",
            rule_name="Repeated failed authentication",
            severity="medium",
            confidence="moderate",
            summary="Five failed authentication attempts in ten minutes",
            status="open",
            first_seen=utc_now(),
            last_seen=utc_now(),
            evidence_event_ids=[str(uuid4())],
            evidence_count=1,
        )
        session.add(alert)
        session.commit()
        alert_id = alert.id

    headers = operator_headers(values["security_token"], values["org_one_id"])
    acknowledged = client.post(
        f"/v1/alerts/{alert_id}/acknowledge",
        json={"note": "Analyst has started reviewing the evidence."},
        headers=headers,
    )
    assert acknowledged.status_code == 200
    assert acknowledged.json()["status"] == "acknowledged"

    note = client.post(
        f"/v1/alerts/{alert_id}/notes",
        json={"note": "Source address appears in repeated authentication failures."},
        headers=headers,
    )
    assert note.status_code == 201
    assert note.json()["action"] == "alert.note.added"

    assigned = client.post(
        f"/v1/alerts/{alert_id}/assign",
        json={"operator_id": str(values["admin_id"])},
        headers=headers,
    )
    assert assigned.status_code == 200
    assert assigned.json()["assigned_operator_id"] == str(values["admin_id"])

    resolved = client.post(
        f"/v1/alerts/{alert_id}/resolve",
        json={
            "resolution_summary": (
                "Reviewed the evidence and confirmed the activity was authorized."
            )
        },
        headers=headers,
    )
    assert resolved.status_code == 200
    assert resolved.json()["status"] == "resolved"
    assert resolved.json()["resolved_at"] is not None
    assert resolved.json()["resolution_summary"].startswith("Reviewed the evidence")

    activity = client.get(
        f"/v1/alerts/{alert_id}/activity",
        headers=headers,
    )
    assert activity.status_code == 200
    actions = [item["action"] for item in activity.json()["items"]]
    assert actions == [
        "alert.acknowledged",
        "alert.note.added",
        "alert.assigned",
        "alert.resolved",
    ]

    with factory() as session:
        persisted = session.get(SecurityAlert, alert_id)
        assert persisted.status == "resolved"
        assert persisted.assigned_operator_id == values["admin_id"]
        assert session.query(AuditRecord).filter(
            AuditRecord.target_id == alert_id
        ).count() == 4


def test_alert_lifecycle_rejects_invalid_transitions_and_foreign_assignee(
    operator_environment,
):
    client, factory, values = operator_environment
    with factory() as session:
        alert = SecurityAlert(
            organization_id=values["org_one_id"],
            fingerprint="d" * 64,
            rule_id="AUTH-001",
            rule_name="Repeated failed authentication",
            severity="medium",
            confidence="moderate",
            summary="Test alert",
            status="open",
            first_seen=utc_now(),
            last_seen=utc_now(),
            evidence_event_ids=[],
            evidence_count=0,
        )
        session.add(alert)
        session.commit()
        alert_id = alert.id

    headers = operator_headers(values["security_token"], values["org_one_id"])
    resolve_before_ack = client.post(
        f"/v1/alerts/{alert_id}/resolve",
        json={"resolution_summary": "This should not resolve before acknowledgement."},
        headers=headers,
    )
    foreign_assignee = client.post(
        f"/v1/alerts/{alert_id}/assign",
        json={"operator_id": str(uuid4())},
        headers=headers,
    )
    assert resolve_before_ack.status_code == 409
    assert foreign_assignee.status_code == 422

    with factory() as session:
        persisted = session.get(SecurityAlert, alert_id)
        assert persisted.status == "open"
        assert persisted.assigned_operator_id is None
        assert session.query(AuditRecord).filter(
            AuditRecord.target_id == alert_id
        ).count() == 0


def test_auditor_cannot_manage_alerts(operator_environment):
    client, factory, values = operator_environment
    with factory() as session:
        alert = SecurityAlert(
            organization_id=values["org_one_id"],
            fingerprint="e" * 64,
            rule_id="AUTH-001",
            rule_name="Repeated failed authentication",
            severity="medium",
            confidence="moderate",
            summary="Test alert",
            status="open",
            first_seen=utc_now(),
            last_seen=utc_now(),
            evidence_event_ids=[],
            evidence_count=0,
        )
        session.add(alert)
        session.commit()
        alert_id = alert.id

    response = client.post(
        f"/v1/alerts/{alert_id}/acknowledge",
        json={},
        headers=operator_headers(values["auditor_token"], values["org_one_id"]),
    )
    assert response.status_code == 403
    with factory() as session:
        assert session.get(SecurityAlert, alert_id).status == "open"



def test_incident_routes_are_tenant_scoped_and_role_protected(operator_environment):
    client, factory, values = operator_environment
    with factory() as session:
        session.add(
            OrganizationMembership(
                organization_id=values["org_two_id"],
                operator_id=values["admin_id"],
                role="admin",
            )
        )
        session.commit()
        timeline_time = utc_now()
        event_id = uuid4()
        session.add(
            TelemetryEvent(
                organization_id=values["org_one_id"],
                agent_id=values["agent_one_id"],
                event_id=event_id,
                schema_version=1,
                event_type="auth.login.failed",
                occurred_at=timeline_time - timedelta(minutes=5),
                payload={"secret": "must-not-appear-in-incident-timeline"},
            )
        )
        alert = SecurityAlert(
            organization_id=values["org_one_id"],
            fingerprint="route-incident-alert",
            rule_id="AUTH-001",
            rule_name="Repeated failed authentication",
            severity="medium",
            confidence="moderate",
            summary="Repeated failed authentication attempts",
            status="open",
            first_seen=timeline_time - timedelta(minutes=5),
            last_seen=timeline_time - timedelta(minutes=5),
            evidence_event_ids=[str(event_id)],
            evidence_count=1,
        )
        session.add(alert)
        session.flush()
        incident = Incident(
            organization_id=values["org_one_id"],
            fingerprint="route-incident",
            title="Cross-agent security activity cluster",
            summary="Low-confidence temporal correlation candidate.",
            severity="medium",
            confidence="low",
            status="open",
            correlation_window_start=utc_now(),
            correlation_window_end=utc_now(),
            first_seen=utc_now(),
            last_seen=utc_now(),
        )
        session.add(incident)
        session.flush()
        session.add(
            IncidentAlertLink(
                organization_id=values["org_one_id"],
                incident_id=incident.id,
                alert_id=alert.id,
            )
        )
        session.add_all(
            [
                AuditRecord(
                    organization_id=values["org_one_id"],
                    actor_type="operator",
                    actor_id=values["admin_id"],
                    action="alert.note.added",
                    target_id=alert.id,
                    details={"note": "Analyst started investigation."},
                    created_at=timeline_time - timedelta(minutes=4),
                ),
                AuditRecord(
                    organization_id=values["org_one_id"],
                    actor_type="system",
                    actor_id=values["agent_one_id"],
                    action="incident.correlated",
                    target_id=incident.id,
                    details={"alert_count": 1},
                    created_at=timeline_time - timedelta(minutes=3),
                ),
            ]
        )
        session.commit()
        incident_id = incident.id

    allowed = client.get(
        "/v1/incidents",
        headers=operator_headers(values["security_token"], values["org_one_id"]),
    )
    detail = client.get(
        f"/v1/incidents/{incident_id}",
        headers=operator_headers(values["security_token"], values["org_one_id"]),
    )
    timeline = client.get(
        f"/v1/incidents/{incident_id}/timeline",
        headers=operator_headers(values["security_token"], values["org_one_id"]),
    )
    denied = client.get(
        "/v1/incidents",
        headers=operator_headers(values["auditor_token"], values["org_one_id"]),
    )
    cross_tenant = client.get(
        f"/v1/incidents/{incident_id}",
        headers=operator_headers(values["admin_token"], values["org_two_id"]),
    )

    assert allowed.status_code == 200
    assert allowed.json()["total"] == 1
    assert detail.status_code == 200
    assert detail.json()["alert_ids"] == [str(alert.id)]
    assert timeline.status_code == 200
    timeline_body = timeline.json()
    assert timeline_body["total"] == 3
    assert [item["entry_type"] for item in timeline_body["items"]] == [
        "telemetry_event",
        "alert_activity",
        "incident_activity",
    ]
    assert "must-not-appear-in-incident-timeline" not in timeline.text
    assert "Analyst started investigation." in timeline.text
    assert denied.status_code == 403
    assert cross_tenant.status_code == 404
