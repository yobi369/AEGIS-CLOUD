"""Tenant-scoped operator services with atomic audit attribution."""

from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis_cloud.authorization import AuthorizationDenied, Permission, require_permission
from aegis_cloud.models import Agent, AuditRecord
from aegis_cloud.security import AuthenticatedOperator


class AgentNotFound(Exception):
    """Raised when an agent does not exist inside the authenticated tenant."""


class AgentAlreadyRevoked(Exception):
    """Raised when an already-revoked agent is targeted again."""


def revoke_agent(
    session: Session,
    operator: AuthenticatedOperator,
    agent_id: UUID,
) -> Agent:
    """Revoke one tenant-owned agent and audit the change in the same transaction.

    Tenant scope and actor identity come exclusively from the authenticated
    operator object. Any persistence failure rolls back both the mutation and
    its audit record.
    """
    require_permission(operator.role, Permission.AGENT_REVOKE)

    agent = session.scalar(
        select(Agent).where(
            Agent.id == agent_id,
            Agent.organization_id == operator.organization_id,
        )
    )
    if agent is None:
        raise AgentNotFound("Agent not found in the authenticated organization.")
    if agent.revoked_at is not None:
        raise AgentAlreadyRevoked("Agent credential is already revoked.")

    agent.revoked_at = datetime.now(UTC)
    session.add(
        AuditRecord(
            organization_id=operator.organization_id,
            actor_type="operator",
            actor_id=operator.operator_id,
            action="agent.credential.revoked",
            target_id=agent.id,
            details={"agent_id": str(agent.id)},
        )
    )
    try:
        session.commit()
    except Exception:
        session.rollback()
        raise

    return agent
