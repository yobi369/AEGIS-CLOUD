"""Tenant-scoped operator services with atomic audit attribution."""

from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from aegis_cloud.authorization import Permission, require_permission
from aegis_cloud.models import Agent, AuditRecord, TelemetryEvent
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



def _validate_page(limit: int, offset: int) -> None:
    if not 1 <= limit <= 100:
        raise ValueError("limit must be between 1 and 100")
    if offset < 0:
        raise ValueError("offset must be zero or greater")


def list_agents(
    session: Session,
    operator: AuthenticatedOperator,
    *,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[Agent], int]:
    """Return a bounded, tenant-scoped agent inventory without credential hashes."""
    require_permission(operator.role, Permission.AGENT_READ)
    _validate_page(limit, offset)
    scope = Agent.organization_id == operator.organization_id
    total = session.scalar(select(func.count()).select_from(Agent).where(scope)) or 0
    items = list(
        session.scalars(
            select(Agent)
            .where(scope)
            .order_by(Agent.created_at.desc(), Agent.id.desc())
            .limit(limit)
            .offset(offset)
        )
    )
    return items, total


def list_audit_records(
    session: Session,
    operator: AuthenticatedOperator,
    *,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[AuditRecord], int]:
    """Return a bounded, tenant-scoped audit history in reverse chronological order."""
    require_permission(operator.role, Permission.AUDIT_READ)
    _validate_page(limit, offset)
    scope = AuditRecord.organization_id == operator.organization_id
    total = (
        session.scalar(select(func.count()).select_from(AuditRecord).where(scope))
        or 0
    )
    items = list(
        session.scalars(
            select(AuditRecord)
            .where(scope)
            .order_by(AuditRecord.created_at.desc(), AuditRecord.id.desc())
            .limit(limit)
            .offset(offset)
        )
    )
    return items, total


def list_telemetry_events(
    session: Session,
    operator: AuthenticatedOperator,
    *,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[TelemetryEvent], int]:
    """Return bounded tenant telemetry; raw payload access requires telemetry.read."""
    require_permission(operator.role, Permission.TELEMETRY_READ)
    _validate_page(limit, offset)
    scope = TelemetryEvent.organization_id == operator.organization_id
    total = (
        session.scalar(
            select(func.count()).select_from(TelemetryEvent).where(scope)
        )
        or 0
    )
    items = list(
        session.scalars(
            select(TelemetryEvent)
            .where(scope)
            .order_by(TelemetryEvent.received_at.desc(), TelemetryEvent.id.desc())
            .limit(limit)
            .offset(offset)
        )
    )
    return items, total
