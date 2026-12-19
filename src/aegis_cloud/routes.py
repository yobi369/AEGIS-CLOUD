"""Authenticated telemetry ingestion and operator routes."""

from datetime import UTC, datetime, timedelta
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from starlette.concurrency import run_in_threadpool
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from aegis_cloud.authorization import Permission
from aegis_cloud.config import get_settings
from aegis_cloud.db import get_db
from aegis_cloud.models import AuditRecord, TelemetryEvent
from aegis_cloud.rate_limits import enforce_agent_quota
from aegis_cloud.schemas import (
    AgentPage,
    AgentRevoked,
    AgentSummary,
    AlertAcknowledgeRequest,
    AlertActivityPage,
    AlertActivityRead,
    AlertAssignRequest,
    AlertNoteRequest,
    AlertResolveRequest,
    AuditRecordPage,
    AuditRecordRead,
    DashboardAuditSummary,
    DashboardEventSummary,
    DashboardOverview,
    IncidentAcknowledgeRequest,
    IncidentAssignRequest,
    IncidentNoteRequest,
    IncidentPage,
    IncidentRead,
    IncidentResolveRequest,
    IncidentTimelineEntry,
    IncidentTimelinePage,
    SecurityAlertPage,
    SecurityAlertRead,
    TelemetryEventAccepted,
    TelemetryEventCreate,
    TelemetryEventPage,
    TelemetryEventRead,
)
from aegis_cloud.security import (
    AuthenticatedAgent,
    AuthenticatedOperator,
    require_operator_permission,
    verify_agent_event_signature,
)
from aegis_cloud.services import (
    AgentAlreadyRevoked,
    AgentNotFound,
    AlertAssigneeNotFound,
    AlertNotFound,
    AlertStateConflict,
    IncidentAssigneeNotFound,
    IncidentNotFound,
    IncidentStateConflict,
    acknowledge_incident,
    acknowledge_security_alert,
    add_alert_investigation_note,
    add_incident_investigation_note,
    assign_incident,
    assign_security_alert,
    correlate_tenant_incident,
    get_dashboard_overview,
    get_incident,
    list_agents,
    list_alert_activity,
    list_audit_records,
    list_incident_timeline,
    list_incidents,
    list_security_alerts,
    list_telemetry_events,
    persist_detection_alerts,
    resolve_incident,
    resolve_security_alert,
    revoke_agent,
)

router = APIRouter(prefix="/v1", tags=["telemetry"])


async def verify_signed_agent_event(
    request: Request,
    key_id: str | None = Header(default=None, alias="X-AEGIS-Key-Id"),
    signature_timestamp: str | None = Header(default=None, alias="X-AEGIS-Timestamp"),
    nonce: str | None = Header(default=None, alias="X-AEGIS-Nonce"),
    signature: str | None = Header(default=None, alias="X-AEGIS-Signature"),
    session: Session = Depends(get_db),  # noqa: B008
    agent: AuthenticatedAgent = Depends(enforce_agent_quota),  # noqa: B008
) -> AuthenticatedAgent:
    """Verify the signed raw request body without blocking the async request loop."""
    await run_in_threadpool(
        verify_agent_event_signature,
        session,
        agent_id=agent.agent_id,
        key_id=key_id,
        timestamp=signature_timestamp,
        nonce=nonce,
        signature=signature,
        body=await request.body(),
    )
    return agent


@router.post(
    "/events",
    response_model=TelemetryEventAccepted,
    status_code=status.HTTP_202_ACCEPTED,
)
def ingest_event(
    event: TelemetryEventCreate,
    session: Session = Depends(get_db),  # noqa: B008
    agent: AuthenticatedAgent = Depends(verify_signed_agent_event),  # noqa: B008
) -> TelemetryEventAccepted:
    """Persist a fresh, signed, tenant-bound event and audit record atomically."""
    settings = get_settings()
    now = datetime.now(UTC)
    oldest_allowed = now - timedelta(seconds=settings.event_max_age_seconds)
    newest_allowed = now + timedelta(seconds=settings.event_max_future_skew_seconds)
    if event.occurred_at < oldest_allowed or event.occurred_at > newest_allowed:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Event timestamp is outside the accepted freshness window",
        )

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
        session.flush()
        persist_detection_alerts(
            session,
            agent.organization_id,
            window_end=event.occurred_at,
            actor_id=agent.agent_id,
        )
        correlate_tenant_incident(
            session,
            agent.organization_id,
            window_end=event.occurred_at,
            actor_id=agent.agent_id,
        )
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



@router.get("/agents", response_model=AgentPage, tags=["operator"])
def get_agents(
    limit: int = Query(50, ge=1, le=100),  # noqa: B008
    offset: int = Query(0, ge=0),  # noqa: B008
    session: Session = Depends(get_db),  # noqa: B008
    operator: AuthenticatedOperator = Depends(  # noqa: B008
        require_operator_permission(Permission.AGENT_READ)  # noqa: B008
    ),
) -> AgentPage:
    """List the authenticated tenant's agents without exposing credential hashes."""
    agents, total = list_agents(session, operator, limit=limit, offset=offset)
    return AgentPage(
        items=[
            AgentSummary(
                agent_id=agent.id,
                name=agent.name,
                created_at=agent.created_at,
                revoked_at=agent.revoked_at,
                credential_status="revoked" if agent.revoked_at else "active",
            )
            for agent in agents
        ],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/audit", response_model=AuditRecordPage, tags=["operator"])
def get_audit_history(
    limit: int = Query(50, ge=1, le=100),  # noqa: B008
    offset: int = Query(0, ge=0),  # noqa: B008
    session: Session = Depends(get_db),  # noqa: B008
    operator: AuthenticatedOperator = Depends(  # noqa: B008
        require_operator_permission(Permission.AUDIT_READ)  # noqa: B008
    ),
) -> AuditRecordPage:
    """Read the authenticated tenant's audit history."""
    records, total = list_audit_records(
        session, operator, limit=limit, offset=offset
    )
    return AuditRecordPage(
        items=[
            AuditRecordRead(
                audit_id=record.id,
                actor_type=record.actor_type,
                actor_id=record.actor_id,
                action=record.action,
                target_id=record.target_id,
                details=record.details,
                created_at=record.created_at,
            )
            for record in records
        ],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/events", response_model=TelemetryEventPage, tags=["operator"])
def get_telemetry_events(
    limit: int = Query(50, ge=1, le=100),  # noqa: B008
    offset: int = Query(0, ge=0),  # noqa: B008
    session: Session = Depends(get_db),  # noqa: B008
    operator: AuthenticatedOperator = Depends(  # noqa: B008
        require_operator_permission(Permission.TELEMETRY_READ)  # noqa: B008
    ),
) -> TelemetryEventPage:
    """Read the authenticated tenant's event records and payloads."""
    events, total = list_telemetry_events(
        session, operator, limit=limit, offset=offset
    )
    return TelemetryEventPage(
        items=[
            TelemetryEventRead(
                event_id=event.event_id,
                agent_id=event.agent_id,
                schema_version=event.schema_version,
                event_type=event.event_type,
                occurred_at=event.occurred_at,
                received_at=event.received_at,
                payload=event.payload,
            )
            for event in events
        ],
        total=total,
        limit=limit,
        offset=offset,
    )



@router.get("/dashboard/overview", response_model=DashboardOverview, tags=["operator"])
def get_operator_dashboard_overview(
    session: Session = Depends(get_db),  # noqa: B008
    operator: AuthenticatedOperator = Depends(  # noqa: B008
        require_operator_permission(Permission.DASHBOARD_READ)  # noqa: B008
    ),
) -> DashboardOverview:
    """Return aggregate indicators and metadata-only recent tenant activity."""
    data = get_dashboard_overview(session, operator)
    return DashboardOverview(
        generated_at=data["generated_at"],
        window_start=data["window_start"],
        total_agents=data["total_agents"],
        active_agents=data["active_agents"],
        revoked_agents=data["revoked_agents"],
        total_events=data["total_events"],
        events_last_24_hours=data["events_last_24_hours"],
        total_audit_records=data["total_audit_records"],
        recent_events=[
            DashboardEventSummary(
                event_id=event.event_id,
                agent_id=event.agent_id,
                event_type=event.event_type,
                occurred_at=event.occurred_at,
                received_at=event.received_at,
            )
            for event in data["recent_events"]
        ],
        recent_audit_activity=[
            DashboardAuditSummary(
                audit_id=record.id,
                actor_type=record.actor_type,
                action=record.action,
                target_id=record.target_id,
                created_at=record.created_at,
            )
            for record in data["recent_audit_activity"]
        ],
    )



@router.get("/alerts", response_model=SecurityAlertPage, tags=["operator"])
def get_security_alerts(
    limit: int = Query(50, ge=1, le=100),  # noqa: B008
    offset: int = Query(0, ge=0),  # noqa: B008
    alert_status: str | None = Query(
        None, alias="status", pattern="^(open|acknowledged|resolved)$"
    ),  # noqa: B008
    session: Session = Depends(get_db),  # noqa: B008
    operator: AuthenticatedOperator = Depends(  # noqa: B008
        require_operator_permission(Permission.ALERT_READ)  # noqa: B008
    ),
) -> SecurityAlertPage:
    """List evidence-linked alerts belonging only to the authenticated tenant."""
    alerts, total = list_security_alerts(
        session, operator, limit=limit, offset=offset, status=alert_status
    )
    return SecurityAlertPage(
        items=[
            SecurityAlertRead(
                alert_id=alert.id,
                fingerprint=alert.fingerprint,
                rule_id=alert.rule_id,
                rule_name=alert.rule_name,
                severity=alert.severity,
                confidence=alert.confidence,
                summary=alert.summary,
                status=alert.status,
                first_seen=alert.first_seen,
                last_seen=alert.last_seen,
                evidence_event_ids=alert.evidence_event_ids,
                evidence_count=alert.evidence_count,
                assigned_operator_id=alert.assigned_operator_id,
                resolved_at=alert.resolved_at,
                resolution_summary=alert.resolution_summary,
                created_at=alert.created_at,
                updated_at=alert.updated_at,
            )
            for alert in alerts
        ],
        total=total,
        limit=limit,
        offset=offset,
    )



def _alert_read(alert) -> SecurityAlertRead:
    return SecurityAlertRead(
        alert_id=alert.id,
        fingerprint=alert.fingerprint,
        rule_id=alert.rule_id,
        rule_name=alert.rule_name,
        severity=alert.severity,
        confidence=alert.confidence,
        summary=alert.summary,
        status=alert.status,
        first_seen=alert.first_seen,
        last_seen=alert.last_seen,
        evidence_event_ids=alert.evidence_event_ids,
        evidence_count=alert.evidence_count,
        assigned_operator_id=alert.assigned_operator_id,
        resolved_at=alert.resolved_at,
        resolution_summary=alert.resolution_summary,
        created_at=alert.created_at,
        updated_at=alert.updated_at,
    )


@router.post(
    "/alerts/{alert_id}/acknowledge",
    response_model=SecurityAlertRead,
    tags=["operator"],
)
def acknowledge_alert_endpoint(
    alert_id: UUID,
    request: AlertAcknowledgeRequest,
    session: Session = Depends(get_db),  # noqa: B008
    operator: AuthenticatedOperator = Depends(  # noqa: B008
        require_operator_permission(Permission.ALERT_MANAGE)  # noqa: B008
    ),
) -> SecurityAlertRead:
    """Acknowledge an open alert and append the analyst action to the audit trail."""
    try:
        alert = acknowledge_security_alert(
            session, operator, alert_id, note=request.note
        )
    except AlertNotFound as exc:
        raise HTTPException(status_code=404, detail="Alert not found") from exc
    except AlertStateConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return _alert_read(alert)


@router.post(
    "/alerts/{alert_id}/assign",
    response_model=SecurityAlertRead,
    tags=["operator"],
)
def assign_alert_endpoint(
    alert_id: UUID,
    request: AlertAssignRequest,
    session: Session = Depends(get_db),  # noqa: B008
    operator: AuthenticatedOperator = Depends(  # noqa: B008
        require_operator_permission(Permission.ALERT_MANAGE)  # noqa: B008
    ),
) -> SecurityAlertRead:
    """Assign an alert to an active operator belonging to this organization."""
    try:
        alert = assign_security_alert(
            session, operator, alert_id, request.operator_id
        )
    except AlertNotFound as exc:
        raise HTTPException(status_code=404, detail="Alert not found") from exc
    except AlertAssigneeNotFound as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except AlertStateConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return _alert_read(alert)


@router.post(
    "/alerts/{alert_id}/resolve",
    response_model=SecurityAlertRead,
    tags=["operator"],
)
def resolve_alert_endpoint(
    alert_id: UUID,
    request: AlertResolveRequest,
    session: Session = Depends(get_db),  # noqa: B008
    operator: AuthenticatedOperator = Depends(  # noqa: B008
        require_operator_permission(Permission.ALERT_MANAGE)  # noqa: B008
    ),
) -> SecurityAlertRead:
    """Resolve an acknowledged alert with a documented investigation outcome."""
    try:
        alert = resolve_security_alert(
            session, operator, alert_id, request.resolution_summary
        )
    except AlertNotFound as exc:
        raise HTTPException(status_code=404, detail="Alert not found") from exc
    except AlertStateConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return _alert_read(alert)


@router.post(
    "/alerts/{alert_id}/notes",
    response_model=AlertActivityRead,
    status_code=status.HTTP_201_CREATED,
    tags=["operator"],
)
def add_alert_note_endpoint(
    alert_id: UUID,
    request: AlertNoteRequest,
    session: Session = Depends(get_db),  # noqa: B008
    operator: AuthenticatedOperator = Depends(  # noqa: B008
        require_operator_permission(Permission.ALERT_MANAGE)  # noqa: B008
    ),
) -> AlertActivityRead:
    """Append an investigation note; existing notes are never overwritten."""
    try:
        record = add_alert_investigation_note(
            session, operator, alert_id, request.note
        )
    except AlertNotFound as exc:
        raise HTTPException(status_code=404, detail="Alert not found") from exc
    except AlertStateConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return AlertActivityRead(
        activity_id=record.id,
        actor_type=record.actor_type,
        actor_id=record.actor_id,
        action=record.action,
        details=record.details,
        created_at=record.created_at,
    )


@router.get(
    "/alerts/{alert_id}/activity",
    response_model=AlertActivityPage,
    tags=["operator"],
)
def get_alert_activity_endpoint(
    alert_id: UUID,
    limit: int = Query(50, ge=1, le=100),  # noqa: B008
    offset: int = Query(0, ge=0),  # noqa: B008
    session: Session = Depends(get_db),  # noqa: B008
    operator: AuthenticatedOperator = Depends(  # noqa: B008
        require_operator_permission(Permission.ALERT_READ)  # noqa: B008
    ),
) -> AlertActivityPage:
    """Read the alert's append-only investigation history in chronological order."""
    try:
        records, total = list_alert_activity(
            session, operator, alert_id, limit=limit, offset=offset
        )
    except AlertNotFound as exc:
        raise HTTPException(status_code=404, detail="Alert not found") from exc
    return AlertActivityPage(
        items=[
            AlertActivityRead(
                activity_id=record.id,
                actor_type=record.actor_type,
                actor_id=record.actor_id,
                action=record.action,
                details=record.details,
                created_at=record.created_at,
            )
            for record in records
        ],
        total=total,
    )



def _incident_read(session: Session, operator: AuthenticatedOperator, incident) -> IncidentRead:
    _stored_incident, alert_ids = get_incident(session, operator, incident.id)
    return IncidentRead(
        incident_id=incident.id,
        title=incident.title,
        summary=incident.summary,
        severity=incident.severity,
        confidence=incident.confidence,
        status=incident.status,
        correlation_window_start=incident.correlation_window_start,
        correlation_window_end=incident.correlation_window_end,
        first_seen=incident.first_seen,
        last_seen=incident.last_seen,
        alert_ids=alert_ids,
        assigned_operator_id=incident.assigned_operator_id,
        resolved_at=incident.resolved_at,
        resolution_summary=incident.resolution_summary,
        created_at=incident.created_at,
        updated_at=incident.updated_at,
    )


@router.get("/incidents", response_model=IncidentPage, tags=["operator"])
def get_incident_list(
    limit: int = Query(50, ge=1, le=100),  # noqa: B008
    offset: int = Query(0, ge=0),  # noqa: B008
    incident_status: str | None = Query(
        None, alias="status", pattern="^(open|investigating|resolved)$"
    ),  # noqa: B008
    session: Session = Depends(get_db),  # noqa: B008
    operator: AuthenticatedOperator = Depends(  # noqa: B008
        require_operator_permission(Permission.INCIDENT_READ)  # noqa: B008
    ),
) -> IncidentPage:
    """List explainable incident candidates scoped to the authenticated tenant."""
    incidents, total = list_incidents(
        session, operator, limit=limit, offset=offset, status=incident_status
    )
    return IncidentPage(
        items=[_incident_read(session, operator, incident) for incident in incidents],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/incidents/{incident_id}", response_model=IncidentRead, tags=["operator"])
def get_incident_detail(
    incident_id: UUID,
    session: Session = Depends(get_db),  # noqa: B008
    operator: AuthenticatedOperator = Depends(  # noqa: B008
        require_operator_permission(Permission.INCIDENT_READ)  # noqa: B008
    ),
) -> IncidentRead:
    """Read one incident candidate and its source alert references."""
    incident, _alert_ids = get_incident(session, operator, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return _incident_read(session, operator, incident)



@router.get(
    "/incidents/{incident_id}/timeline",
    response_model=IncidentTimelinePage,
    tags=["operator"],
)
def get_incident_timeline(
    incident_id: UUID,
    limit: int = Query(100, ge=1, le=100),  # noqa: B008
    offset: int = Query(0, ge=0),  # noqa: B008
    session: Session = Depends(get_db),  # noqa: B008
    operator: AuthenticatedOperator = Depends(  # noqa: B008
        require_operator_permission(Permission.INCIDENT_READ)  # noqa: B008
    ),
) -> IncidentTimelinePage:
    """Read metadata-only evidence and audit activity in chronological order."""
    try:
        entries, total = list_incident_timeline(
            session, operator, incident_id, limit=limit, offset=offset
        )
    except IncidentNotFound as exc:
        raise HTTPException(status_code=404, detail="Incident not found") from exc
    return IncidentTimelinePage(
        items=[
            IncidentTimelineEntry(**entry)
            for entry in entries
        ],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.post("/incidents/{incident_id}/acknowledge", response_model=IncidentRead, tags=["operator"])
def acknowledge_incident_endpoint(
    incident_id: UUID,
    request: IncidentAcknowledgeRequest,
    session: Session = Depends(get_db),  # noqa: B008
    operator: AuthenticatedOperator = Depends(  # noqa: B008
        require_operator_permission(Permission.INCIDENT_MANAGE)  # noqa: B008
    ),
) -> IncidentRead:
    try:
        incident = acknowledge_incident(session, operator, incident_id, note=request.note)
    except IncidentNotFound as exc:
        raise HTTPException(status_code=404, detail="Incident not found") from exc
    except IncidentStateConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return _incident_read(session, operator, incident)


@router.post("/incidents/{incident_id}/assign", response_model=IncidentRead, tags=["operator"])
def assign_incident_endpoint(
    incident_id: UUID,
    request: IncidentAssignRequest,
    session: Session = Depends(get_db),  # noqa: B008
    operator: AuthenticatedOperator = Depends(  # noqa: B008
        require_operator_permission(Permission.INCIDENT_MANAGE)  # noqa: B008
    ),
) -> IncidentRead:
    try:
        incident = assign_incident(session, operator, incident_id, request.operator_id)
    except IncidentNotFound as exc:
        raise HTTPException(status_code=404, detail="Incident not found") from exc
    except IncidentAssigneeNotFound as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except IncidentStateConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return _incident_read(session, operator, incident)


@router.post("/incidents/{incident_id}/resolve", response_model=IncidentRead, tags=["operator"])
def resolve_incident_endpoint(
    incident_id: UUID,
    request: IncidentResolveRequest,
    session: Session = Depends(get_db),  # noqa: B008
    operator: AuthenticatedOperator = Depends(  # noqa: B008
        require_operator_permission(Permission.INCIDENT_MANAGE)  # noqa: B008
    ),
) -> IncidentRead:
    try:
        incident = resolve_incident(
            session, operator, incident_id, request.resolution_summary
        )
    except IncidentNotFound as exc:
        raise HTTPException(status_code=404, detail="Incident not found") from exc
    except IncidentStateConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return _incident_read(session, operator, incident)


@router.post("/incidents/{incident_id}/notes", status_code=201, tags=["operator"])
def add_incident_note_endpoint(
    incident_id: UUID,
    request: IncidentNoteRequest,
    session: Session = Depends(get_db),  # noqa: B008
    operator: AuthenticatedOperator = Depends(  # noqa: B008
        require_operator_permission(Permission.INCIDENT_MANAGE)  # noqa: B008
    ),
) -> dict:
    try:
        record = add_incident_investigation_note(
            session, operator, incident_id, request.note
        )
    except IncidentNotFound as exc:
        raise HTTPException(status_code=404, detail="Incident not found") from exc
    except IncidentStateConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {
        "activity_id": record.id,
        "actor_type": record.actor_type,
        "actor_id": record.actor_id,
        "action": record.action,
        "details": record.details,
        "created_at": record.created_at,
    }
