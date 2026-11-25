"""Authenticated telemetry ingestion and operator routes."""

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from aegis_cloud.authorization import Permission
from aegis_cloud.db import get_db
from aegis_cloud.models import AuditRecord, TelemetryEvent
from aegis_cloud.schemas import AgentRevoked, TelemetryEventAccepted, TelemetryEventCreate
from aegis_cloud.security import (
    AuthenticatedAgent,
    AuthenticatedOperator,
    authenticate_agent,
    require_operator_permission,
)
from aegis_cloud.services import AgentAlreadyRevoked, AgentNotFound, revoke_agent

router = APIRouter(prefix="/v1", tags=["telemetry"])


@router.post(
    "/events",
    response_model=TelemetryEventAccepted,
    status_code=status.HTTP_202_ACCEPTED,
)
def ingest_event(
    event: TelemetryEventCreate,
    session: Session = Depends(get_db),  # noqa: B008
    agent: AuthenticatedAgent = Depends(authenticate_agent),  # noqa: B008
) -> TelemetryEventAccepted:
    """Persist a tenant-bound event and audit record in one transaction."""
    record = TelemetryEvent(
        organization_id=agent.organization_id,
        agent_id=agent.agent_id,
        event_id=event.event_id,
        schema_version=event.schema_version,
        event_type=event.event_type,
        occurred_at=event.occurred_at,
        payload=event.payload,
    )
    audit = AuditRecord(
        organization_id=agent.organization_id,
        actor_type="agent",
        actor_id=agent.agent_id,
        action="telemetry.event.accepted",
        target_id=event.event_id,
        details={
            "schema_version": event.schema_version,
            "event_type": event.event_type,
        },
    )
    try:
        session.add_all([record, audit])
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Event already accepted or violates an integrity constraint",
        ) from exc

    return TelemetryEventAccepted(event_id=event.event_id)


@router.delete(
    "/agents/{agent_id}",
    response_model=AgentRevoked,
    tags=["operator"],
)
def revoke_agent_endpoint(
    agent_id: UUID,
    session: Session = Depends(get_db),  # noqa: B008
    operator: AuthenticatedOperator = Depends(  # noqa: B008
        require_operator_permission(Permission.AGENT_REVOKE)  # noqa: B008
    ),
) -> AgentRevoked:
    """Revoke an agent credential within the authenticated operator tenant."""
    try:
        agent = revoke_agent(session, operator, agent_id)
    except AgentNotFound as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Agent not found",
        ) from exc
    except AgentAlreadyRevoked as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Agent credential is already revoked",
        ) from exc

    return AgentRevoked(agent_id=agent.id)
