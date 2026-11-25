"""Tests for tenant-scoped operator service operations."""

from datetime import UTC, datetime
from uuid import uuid4

import pytest
from sqlalchemy import event, select

from aegis_cloud.authorization import AuthorizationDenied
from aegis_cloud.models import Agent, AuditRecord, Organization
from aegis_cloud.security import AuthenticatedOperator
from aegis_cloud.services import (
    AgentAlreadyRevoked,
    AgentNotFound,
    revoke_agent,
)


def create_tenant_agent(db_session, name):
    organization = Organization(name=f"{name} tenant")
    db_session.add(organization)
    db_session.flush()
    agent = Agent(
        organization_id=organization.id,
        name=name,
        token_hash=f"{uuid4().hex}{uuid4().hex}",
    )
    db_session.add(agent)
    db_session.commit()
    return organization, agent


def test_revoke_agent_records_verified_operator_and_tenant_atomically(db_session):
    organization, agent = create_tenant_agent(db_session, "edge-one")
    operator_id = uuid4()
    operator = AuthenticatedOperator(
        operator_id=operator_id,
        organization_id=organization.id,
        role="admin",
    )

    revoked = revoke_agent(db_session, operator, agent.id)

    audit = db_session.scalar(
        select(AuditRecord).where(AuditRecord.target_id == agent.id)
    )
    assert revoked.revoked_at is not None
    assert audit.organization_id == organization.id
    assert audit.actor_type == "operator"
    assert audit.actor_id == operator_id
    assert audit.action == "agent.credential.revoked"
    assert audit.details == {"agent_id": str(agent.id)}


def test_revoke_agent_rejects_cross_tenant_target(db_session):
    _tenant, agent = create_tenant_agent(db_session, "foreign-edge")
    other_tenant, _other_agent = create_tenant_agent(db_session, "local-edge")
    operator = AuthenticatedOperator(
        operator_id=uuid4(),
        organization_id=other_tenant.id,
        role="owner",
    )

    with pytest.raises(AgentNotFound):
        revoke_agent(db_session, operator, agent.id)

    assert db_session.get(Agent, agent.id).revoked_at is None
    assert db_session.scalar(select(AuditRecord)) is None


def test_revoke_agent_denies_role_without_permission(db_session):
    organization, agent = create_tenant_agent(db_session, "auditor-edge")
    operator = AuthenticatedOperator(
        operator_id=uuid4(),
        organization_id=organization.id,
        role="auditor",
    )

    with pytest.raises(AuthorizationDenied):
        revoke_agent(db_session, operator, agent.id)

    assert db_session.get(Agent, agent.id).revoked_at is None
    assert db_session.scalar(select(AuditRecord)) is None


def test_revoke_agent_rejects_already_revoked_target(db_session):
    organization, agent = create_tenant_agent(db_session, "revoked-edge")
    agent.revoked_at = datetime.now(UTC)
    db_session.commit()
    operator = AuthenticatedOperator(
        operator_id=uuid4(),
        organization_id=organization.id,
        role="owner",
    )

    with pytest.raises(AgentAlreadyRevoked):
        revoke_agent(db_session, operator, agent.id)

    assert db_session.scalar(select(AuditRecord)) is None


def test_audit_failure_rolls_back_agent_revocation(db_session):
    organization, agent = create_tenant_agent(db_session, "rollback-edge")
    operator = AuthenticatedOperator(
        operator_id=uuid4(),
        organization_id=organization.id,
        role="owner",
    )

    def reject_audit_flush(_session, _flush_context, instances):
        if any(isinstance(item, AuditRecord) for item in (instances or [])):
            raise RuntimeError("simulated audit persistence failure")

    event.listen(db_session, "before_flush", reject_audit_flush)
    try:
        with pytest.raises(RuntimeError, match="simulated audit persistence failure"):
            revoke_agent(db_session, operator, agent.id)
    finally:
        event.remove(db_session, "before_flush", reject_audit_flush)

    db_session.expire_all()
    assert db_session.get(Agent, agent.id).revoked_at is None
    assert db_session.scalar(select(AuditRecord)) is None
