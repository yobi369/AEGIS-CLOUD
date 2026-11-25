"""HTTP authorization and tenant-isolation tests for operator routes."""

import os
import secrets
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
    Operator,
    Organization,
    OrganizationMembership,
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

        admin_token = secrets.token_urlsafe(32)
        auditor_token = secrets.token_urlsafe(32)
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
        session.add_all([agent_one, agent_two, admin, auditor])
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
            ]
        )
        session.commit()
        values = {
            "org_one_id": org_one.id,
            "org_two_id": org_two.id,
            "agent_one_id": agent_one.id,
            "agent_two_id": agent_two.id,
            "admin_id": admin.id,
            "admin_token": admin_token,
            "auditor_token": auditor_token,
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
        from aegis_cloud.models import utc_now

        agent.revoked_at = utc_now()
        session.commit()

    response = client.delete(
        f"/v1/agents/{values['agent_one_id']}",
        headers=operator_headers(values["admin_token"], values["org_one_id"]),
    )

    assert response.status_code == 409
