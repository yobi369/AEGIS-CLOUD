"""Tenant-scoped operator services with atomic audit attribution."""

import hashlib
from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from aegis_cloud.authorization import Permission, require_permission
from aegis_cloud.detection import detect_suspicious_activity
from aegis_cloud.models import (
    Agent,
    AuditRecord,
    Incident,
    IncidentAlertLink,
    Operator,
    OrganizationMembership,
    SecurityAlert,
    TelemetryEvent,
)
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



def get_dashboard_overview(
    session: Session,
    operator: AuthenticatedOperator,
    *,
    recent_limit: int = 10,
) -> dict:
    """Aggregate tenant health indicators without exposing telemetry payloads."""
    require_permission(operator.role, Permission.DASHBOARD_READ)
    if not 1 <= recent_limit <= 20:
        raise ValueError("recent_limit must be between 1 and 20")

    now = datetime.now(UTC)
    window_start = now - timedelta(hours=24)
    organization_id = operator.organization_id

    total_agents = session.scalar(
        select(func.count()).select_from(Agent).where(
            Agent.organization_id == organization_id
        )
    ) or 0
    active_agents = session.scalar(
        select(func.count()).select_from(Agent).where(
            Agent.organization_id == organization_id,
            Agent.revoked_at.is_(None),
        )
    ) or 0
    revoked_agents = total_agents - active_agents

    total_events = session.scalar(
        select(func.count()).select_from(TelemetryEvent).where(
            TelemetryEvent.organization_id == organization_id
        )
    ) or 0
    events_last_24_hours = session.scalar(
        select(func.count()).select_from(TelemetryEvent).where(
            TelemetryEvent.organization_id == organization_id,
            TelemetryEvent.received_at >= window_start,
        )
    ) or 0
    total_audit_records = session.scalar(
        select(func.count()).select_from(AuditRecord).where(
            AuditRecord.organization_id == organization_id
        )
    ) or 0

    recent_events = list(
        session.scalars(
            select(TelemetryEvent)
            .where(TelemetryEvent.organization_id == organization_id)
            .order_by(TelemetryEvent.received_at.desc(), TelemetryEvent.id.desc())
            .limit(recent_limit)
        )
    )
    recent_audit_activity = list(
        session.scalars(
            select(AuditRecord)
            .where(AuditRecord.organization_id == organization_id)
            .order_by(AuditRecord.created_at.desc(), AuditRecord.id.desc())
            .limit(recent_limit)
        )
    )

    return {
        "generated_at": now,
        "window_start": window_start,
        "total_agents": total_agents,
        "active_agents": active_agents,
        "revoked_agents": revoked_agents,
        "total_events": total_events,
        "events_last_24_hours": events_last_24_hours,
        "total_audit_records": total_audit_records,
        "recent_events": recent_events,
        "recent_audit_activity": recent_audit_activity,
    }



def persist_detection_alerts(
    session: Session,
    organization_id: UUID,
    *,
    window_end: datetime,
    actor_id: UUID,
) -> list[SecurityAlert]:
    """Evaluate one tenant-local window and persist deduplicated alert evidence.

    The caller owns the surrounding transaction. Event ingestion therefore
    commits the event, alert, and system audit record atomically.
    """
    from aegis_cloud.detection import BRUTE_FORCE_WINDOW

    if window_end.tzinfo is None or window_end.utcoffset() is None:
        raise ValueError("window_end must be timezone-aware")
    window_start = window_end - BRUTE_FORCE_WINDOW
    events = list(
        session.scalars(
            select(TelemetryEvent).where(
                TelemetryEvent.organization_id == organization_id,
                TelemetryEvent.event_type == "auth.login.failed",
                TelemetryEvent.occurred_at >= window_start,
                TelemetryEvent.occurred_at <= window_end,
            )
        )
    )
    detections = detect_suspicious_activity(organization_id, events)
    persisted: list[SecurityAlert] = []
    now = datetime.now(UTC)
    for detection in detections:
        alert = session.scalar(
            select(SecurityAlert).where(
                SecurityAlert.organization_id == organization_id,
                SecurityAlert.fingerprint == detection.fingerprint,
            )
        )
        is_new = alert is None
        if is_new:
            alert = SecurityAlert(
                organization_id=organization_id,
                fingerprint=detection.fingerprint,
                rule_id=detection.rule_id,
                rule_name=detection.rule_name,
                severity=detection.severity,
                confidence=detection.confidence,
                summary=detection.summary,
                status="open",
                first_seen=detection.first_seen,
                last_seen=detection.last_seen,
                evidence_event_ids=[str(item) for item in detection.evidence_event_ids],
                evidence_count=detection.evidence_count,
                created_at=now,
                updated_at=now,
            )
            session.add(alert)
            session.flush()
            session.add(
                AuditRecord(
                    organization_id=organization_id,
                    actor_type="system",
                    actor_id=actor_id,
                    action="detection.alert.created",
                    target_id=alert.id,
                    details={
                        "rule_id": detection.rule_id,
                        "evidence_count": detection.evidence_count,
                    },
                )
            )
        else:
            existing_ids = set(alert.evidence_event_ids)
            existing_ids.update(str(item) for item in detection.evidence_event_ids)
            alert.evidence_event_ids = sorted(existing_ids)
            alert.evidence_count = len(existing_ids)
            alert.first_seen = min(alert.first_seen, detection.first_seen)
            alert.last_seen = max(alert.last_seen, detection.last_seen)
            alert.summary = (
                f"{alert.evidence_count} failed authentication attempts from one "
                "source address have been observed within correlated ten-minute windows"
            )
            alert.updated_at = now
            if alert.status == "resolved":
                alert.status = "open"
                alert.resolved_at = None
                alert.resolution_summary = None
                session.add(
                    AuditRecord(
                        organization_id=organization_id,
                        actor_type="system",
                        actor_id=actor_id,
                        action="alert.reopened",
                        target_id=alert.id,
                        details={
                            "reason": "new_qualifying_evidence",
                            "evidence_count": alert.evidence_count,
                        },
                    )
                )
        persisted.append(alert)
    session.flush()
    return persisted


def list_security_alerts(
    session: Session,
    operator: AuthenticatedOperator,
    *,
    limit: int = 50,
    offset: int = 0,
    status: str | None = None,
) -> tuple[list[SecurityAlert], int]:
    """Return a bounded alert list scoped to the authenticated organization."""
    require_permission(operator.role, Permission.ALERT_READ)
    _validate_page(limit, offset)
    if status is not None and status not in {"open", "acknowledged", "resolved"}:
        raise ValueError("status must be open, acknowledged, or resolved")
    scope = SecurityAlert.organization_id == operator.organization_id
    if status is not None:
        scope = scope & (SecurityAlert.status == status)
    total = (
        session.scalar(select(func.count()).select_from(SecurityAlert).where(scope))
        or 0
    )
    items = list(
        session.scalars(
            select(SecurityAlert)
            .where(scope)
            .order_by(SecurityAlert.last_seen.desc(), SecurityAlert.id.desc())
            .limit(limit)
            .offset(offset)
        )
    )
    return items, total



class AlertNotFound(Exception):
    """Raised when an alert is outside the authenticated tenant or absent."""


class AlertStateConflict(Exception):
    """Raised when an alert lifecycle transition is not permitted."""


class AlertAssigneeNotFound(Exception):
    """Raised when the requested assignee is not an active tenant member."""


def _get_alert_for_update(
    session: Session, operator: AuthenticatedOperator, alert_id: UUID
) -> SecurityAlert:
    alert = session.scalar(
        select(SecurityAlert)
        .where(
            SecurityAlert.id == alert_id,
            SecurityAlert.organization_id == operator.organization_id,
        )
        .with_for_update()
    )
    if alert is None:
        raise AlertNotFound("Alert not found.")
    return alert


def _record_alert_activity(
    session: Session,
    operator: AuthenticatedOperator,
    alert: SecurityAlert,
    action: str,
    details: dict,
) -> None:
    session.add(
        AuditRecord(
            organization_id=operator.organization_id,
            actor_type="operator",
            actor_id=operator.operator_id,
            action=action,
            target_id=alert.id,
            details=details,
        )
    )


def acknowledge_security_alert(
    session: Session,
    operator: AuthenticatedOperator,
    alert_id: UUID,
    *,
    note: str | None = None,
) -> SecurityAlert:
    """Move an open alert to acknowledged and append immutable audit activity."""
    require_permission(operator.role, Permission.ALERT_MANAGE)
    alert = _get_alert_for_update(session, operator, alert_id)
    if alert.status != "open":
        raise AlertStateConflict("Only open alerts can be acknowledged.")
    now = datetime.now(UTC)
    alert.status = "acknowledged"
    alert.updated_at = now
    details = {"from_status": "open", "to_status": "acknowledged"}
    if note:
        details["note"] = note
    _record_alert_activity(
        session, operator, alert, "alert.acknowledged", details
    )
    try:
        session.commit()
    except Exception:
        session.rollback()
        raise
    return alert


def assign_security_alert(
    session: Session,
    operator: AuthenticatedOperator,
    alert_id: UUID,
    assignee_id: UUID,
) -> SecurityAlert:
    """Assign an alert only to an active operator membership in this tenant."""
    require_permission(operator.role, Permission.ALERT_MANAGE)
    alert = _get_alert_for_update(session, operator, alert_id)
    if alert.status == "resolved":
        raise AlertStateConflict("Resolved alerts cannot be reassigned.")
    membership = session.scalar(
        select(OrganizationMembership).where(
            OrganizationMembership.organization_id == operator.organization_id,
            OrganizationMembership.operator_id == assignee_id,
            OrganizationMembership.is_active.is_(True),
        )
    )
    assignee = session.scalar(
        select(Operator).where(
            Operator.id == assignee_id,
            Operator.is_active.is_(True),
            Operator.revoked_at.is_(None),
        )
    )
    if membership is None or assignee is None:
        raise AlertAssigneeNotFound("Assignee is not an active member of this organization.")
    previous_assignee = alert.assigned_operator_id
    alert.assigned_operator_id = assignee_id
    alert.updated_at = datetime.now(UTC)
    _record_alert_activity(
        session,
        operator,
        alert,
        "alert.assigned",
        {
            "previous_assignee_id": (
                str(previous_assignee) if previous_assignee else None
            ),
            "assigned_operator_id": str(assignee_id),
        },
    )
    try:
        session.commit()
    except Exception:
        session.rollback()
        raise
    return alert


def resolve_security_alert(
    session: Session,
    operator: AuthenticatedOperator,
    alert_id: UUID,
    resolution_summary: str,
) -> SecurityAlert:
    """Resolve an acknowledged alert with a required analyst outcome summary."""
    require_permission(operator.role, Permission.ALERT_MANAGE)
    alert = _get_alert_for_update(session, operator, alert_id)
    if alert.status != "acknowledged":
        raise AlertStateConflict("Only acknowledged alerts can be resolved.")
    now = datetime.now(UTC)
    alert.status = "resolved"
    alert.resolved_at = now
    alert.resolution_summary = resolution_summary
    alert.updated_at = now
    _record_alert_activity(
        session,
        operator,
        alert,
        "alert.resolved",
        {
            "from_status": "acknowledged",
            "to_status": "resolved",
            "resolution_summary": resolution_summary,
        },
    )
    try:
        session.commit()
    except Exception:
        session.rollback()
        raise
    return alert


def add_alert_investigation_note(
    session: Session,
    operator: AuthenticatedOperator,
    alert_id: UUID,
    note: str,
) -> AuditRecord:
    """Append an analyst note to the alert's immutable audit trail."""
    require_permission(operator.role, Permission.ALERT_MANAGE)
    alert = _get_alert_for_update(session, operator, alert_id)
    if alert.status == "resolved":
        raise AlertStateConflict("Resolved alerts cannot receive new investigation notes.")
    record = AuditRecord(
        organization_id=operator.organization_id,
        actor_type="operator",
        actor_id=operator.operator_id,
        action="alert.note.added",
        target_id=alert.id,
        details={"note": note},
    )
    alert.updated_at = datetime.now(UTC)
    session.add(record)
    try:
        session.commit()
    except Exception:
        session.rollback()
        raise
    return record


def list_alert_activity(
    session: Session,
    operator: AuthenticatedOperator,
    alert_id: UUID,
    *,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[AuditRecord], int]:
    """Return the append-only investigation history for one tenant-owned alert."""
    require_permission(operator.role, Permission.ALERT_READ)
    _validate_page(limit, offset)
    _get_alert_for_update(session, operator, alert_id)
    scope = (
        (AuditRecord.organization_id == operator.organization_id)
        & (AuditRecord.target_id == alert_id)
        & AuditRecord.action.like("alert.%")
    )
    total = (
        session.scalar(select(func.count()).select_from(AuditRecord).where(scope))
        or 0
    )
    records = list(
        session.scalars(
            select(AuditRecord)
            .where(scope)
            .order_by(AuditRecord.created_at.asc(), AuditRecord.id.asc())
            .limit(limit)
            .offset(offset)
        )
    )
    return records, total



INCIDENT_CORRELATION_WINDOW = timedelta(minutes=30)
_SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def correlate_tenant_incident(
    session: Session,
    organization_id: UUID,
    *,
    window_end: datetime,
    actor_id: UUID,
) -> Incident | None:
    """Create/update a cautious incident candidate from multi-alert, multi-agent evidence.

    Correlation is tenant-local and uses a rolling 30-minute evidence window.
    A fixed time bucket supplies a stable idempotency key. The result is
    deliberately low-confidence: temporal proximity and agent diversity are
    not proof of a shared actor, campaign, or causal relationship.
    """
    if window_end.tzinfo is None or window_end.utcoffset() is None:
        raise ValueError("window_end must be timezone-aware")

    bucket_seconds = int(INCIDENT_CORRELATION_WINDOW.total_seconds())
    bucket_epoch = int(window_end.timestamp()) // bucket_seconds * bucket_seconds
    bucket_start = datetime.fromtimestamp(bucket_epoch, UTC)
    window_start = window_end - INCIDENT_CORRELATION_WINDOW

    alerts = list(
        session.scalars(
            select(SecurityAlert).where(
                SecurityAlert.organization_id == organization_id,
                SecurityAlert.last_seen >= window_end - INCIDENT_CORRELATION_WINDOW,
                SecurityAlert.first_seen <= window_end,
            )
        )
    )
    if len(alerts) < 2:
        return None

    evidence_ids = {
        UUID(event_id)
        for alert in alerts
        for event_id in alert.evidence_event_ids
    }
    if not evidence_ids:
        return None
    evidence_events = list(
        session.scalars(
            select(TelemetryEvent).where(
                TelemetryEvent.organization_id == organization_id,
                TelemetryEvent.event_id.in_(evidence_ids),
            )
        )
    )
    agent_ids = {event.agent_id for event in evidence_events}
    if len(agent_ids) < 2:
        return None

    alert_ids = sorted((alert.id for alert in alerts), key=str)
    material = (
        f"{organization_id}:cross-agent-alert-cluster:{bucket_start.isoformat()}"
    )
    fingerprint = hashlib.sha256(material.encode("utf-8")).hexdigest()
    incident = session.scalar(
        select(Incident).where(
            Incident.organization_id == organization_id,
            Incident.fingerprint == fingerprint,
        )
    )
    now = datetime.now(UTC)
    is_new = incident is None
    severity = max(
        (alert.severity for alert in alerts),
        key=lambda value: _SEVERITY_ORDER.get(value, 0),
    )
    first_seen = min(alert.first_seen for alert in alerts)
    last_seen = max(alert.last_seen for alert in alerts)
    if incident is None:
        incident = Incident(
            organization_id=organization_id,
            fingerprint=fingerprint,
            title="Cross-agent security activity cluster",
            summary=(
                f"{len(alerts)} detection alerts across {len(agent_ids)} agents "
                "overlap within a rolling 30-minute window. Temporal and agent "
                "overlap justify investigation but do not establish common causation."
            ),
            severity=severity,
            confidence="low",
            status="open",
            correlation_window_start=window_start,
            correlation_window_end=window_end,
            first_seen=first_seen,
            last_seen=last_seen,
            created_at=now,
            updated_at=now,
        )
        session.add(incident)
        session.flush()
        session.add(
            AuditRecord(
                organization_id=organization_id,
                actor_type="system",
                actor_id=actor_id,
                action="incident.correlated",
                target_id=incident.id,
                details={
                    "alert_count": len(alert_ids),
                    "agent_count": len(agent_ids),
                    "confidence": "low",
                    "correlation_window_minutes": 30,
                },
            )
        )
    else:
        incident.severity = severity
        incident.summary = (
            f"{len(alerts)} detection alerts across {len(agent_ids)} agents "
            "overlap within a rolling 30-minute window. Temporal and agent "
            "overlap justify investigation but do not establish common causation."
        )
        incident.correlation_window_start = window_start
        incident.correlation_window_end = window_end
        incident.first_seen = min(incident.first_seen, first_seen)
        incident.last_seen = max(incident.last_seen, last_seen)
        incident.updated_at = now

    existing_links = set(
        session.scalars(
            select(IncidentAlertLink.alert_id).where(
                IncidentAlertLink.organization_id == organization_id,
                IncidentAlertLink.incident_id == incident.id,
            )
        )
    )
    newly_linked_ids = [
        alert_id for alert_id in alert_ids if alert_id not in existing_links
    ]
    for alert_id in newly_linked_ids:
        session.add(
            IncidentAlertLink(
                organization_id=organization_id,
                incident_id=incident.id,
                alert_id=alert_id,
            )
        )
    if not is_new and newly_linked_ids:
        session.add(
            AuditRecord(
                organization_id=organization_id,
                actor_type="system",
                actor_id=actor_id,
                action="incident.evidence.updated",
                target_id=incident.id,
                details={
                    "new_alert_ids": [str(alert_id) for alert_id in newly_linked_ids],
                    "linked_alert_count": len(existing_links) + len(newly_linked_ids),
                },
            )
        )
    session.flush()
    return incident


def list_incidents(
    session: Session,
    operator: AuthenticatedOperator,
    *,
    limit: int = 50,
    offset: int = 0,
    status: str | None = None,
) -> tuple[list[Incident], int]:
    """List tenant-owned incident candidates without exposing cross-tenant data."""
    require_permission(operator.role, Permission.INCIDENT_READ)
    _validate_page(limit, offset)
    if status is not None and status not in {"open", "investigating", "resolved"}:
        raise ValueError("status must be open, investigating, or resolved")
    scope = Incident.organization_id == operator.organization_id
    if status is not None:
        scope = scope & (Incident.status == status)
    total = (
        session.scalar(select(func.count()).select_from(Incident).where(scope)) or 0
    )
    items = list(
        session.scalars(
            select(Incident)
            .where(scope)
            .order_by(Incident.last_seen.desc(), Incident.id.desc())
            .limit(limit)
            .offset(offset)
        )
    )
    return items, total


def get_incident(
    session: Session,
    operator: AuthenticatedOperator,
    incident_id: UUID,
) -> tuple[Incident | None, list[UUID]]:
    """Return one tenant-owned incident and its linked alert IDs."""
    require_permission(operator.role, Permission.INCIDENT_READ)
    incident = session.scalar(
        select(Incident).where(
            Incident.id == incident_id,
            Incident.organization_id == operator.organization_id,
        )
    )
    if incident is None:
        return None, []
    alert_ids = list(
        session.scalars(
            select(IncidentAlertLink.alert_id)
            .where(
                IncidentAlertLink.organization_id == operator.organization_id,
                IncidentAlertLink.incident_id == incident.id,
            )
            .order_by(IncidentAlertLink.linked_at.asc(), IncidentAlertLink.alert_id.asc())
        )
    )
    return incident, alert_ids



class IncidentNotFound(Exception):
    """Raised when an incident is absent from the authenticated organization."""


def list_incident_timeline(
    session: Session,
    operator: AuthenticatedOperator,
    incident_id: UUID,
    *,
    limit: int = 100,
    offset: int = 0,
) -> tuple[list[dict], int]:
    """Merge linked event metadata and audit-backed analyst activity chronologically."""
    require_permission(operator.role, Permission.INCIDENT_READ)
    _validate_page(limit, offset)
    incident = session.scalar(
        select(Incident).where(
            Incident.id == incident_id,
            Incident.organization_id == operator.organization_id,
        )
    )
    if incident is None:
        raise IncidentNotFound("Incident not found.")

    alert_ids = list(
        session.scalars(
            select(IncidentAlertLink.alert_id).where(
                IncidentAlertLink.organization_id == operator.organization_id,
                IncidentAlertLink.incident_id == incident.id,
            )
        )
    )
    alerts = list(
        session.scalars(
            select(SecurityAlert).where(
                SecurityAlert.organization_id == operator.organization_id,
                SecurityAlert.id.in_(alert_ids),
            )
        )
    ) if alert_ids else []
    evidence_ids = {
        UUID(event_id)
        for alert in alerts
        for event_id in alert.evidence_event_ids
    }

    entries: list[dict] = []
    if evidence_ids:
        events = list(
            session.scalars(
                select(TelemetryEvent)
                .where(
                    TelemetryEvent.organization_id == operator.organization_id,
                    TelemetryEvent.event_id.in_(evidence_ids),
                )
                .order_by(TelemetryEvent.occurred_at.asc(), TelemetryEvent.id.asc())
            )
        )
        for event in events:
            entries.append(
                {
                    "entry_id": event.id,
                    "entry_type": "telemetry_event",
                    "occurred_at": event.occurred_at,
                    "action": event.event_type,
                    "summary": f"{event.event_type} observed by agent {event.agent_id}",
                    "actor_type": "agent",
                    "actor_id": event.agent_id,
                    "agent_id": event.agent_id,
                    "alert_id": None,
                    "event_id": event.event_id,
                    "details": {"schema_version": event.schema_version},
                }
            )

    target_ids = [incident.id, *alert_ids]
    audit_records = list(
        session.scalars(
            select(AuditRecord)
            .where(
                AuditRecord.organization_id == operator.organization_id,
                AuditRecord.target_id.in_(target_ids),
                or_(
                    AuditRecord.action.like("incident.%"),
                    AuditRecord.action.like("alert.%"),
                    AuditRecord.action == "detection.alert.created",
                ),
            )
            .order_by(AuditRecord.created_at.asc(), AuditRecord.id.asc())
        )
    )
    for record in audit_records:
        is_incident_activity = record.target_id == incident.id
        note = record.details.get("note")
        resolution = record.details.get("resolution_summary")
        if note:
            summary = f"Investigation note: {note}"
        elif resolution:
            summary = f"Resolution recorded: {resolution}"
        else:
            summary = record.action.replace(".", " ")
        entries.append(
            {
                "entry_id": record.id,
                "entry_type": (
                    "incident_activity" if is_incident_activity else "alert_activity"
                ),
                "occurred_at": record.created_at,
                "action": record.action,
                "summary": summary,
                "actor_type": record.actor_type,
                "actor_id": record.actor_id,
                "agent_id": None,
                "alert_id": None if is_incident_activity else record.target_id,
                "event_id": None,
                "details": record.details,
            }
        )

    entries.sort(key=lambda item: (item["occurred_at"], str(item["entry_id"])))
    total = len(entries)
    return entries[offset : offset + limit], total


class IncidentStateConflict(Exception):
    """Raised when an incident lifecycle transition is not permitted."""


class IncidentAssigneeNotFound(Exception):
    """Raised when an assignee is not an active member of this organization."""


def _get_incident_for_update(
    session: Session, operator: AuthenticatedOperator, incident_id: UUID
) -> Incident:
    incident = session.scalar(
        select(Incident)
        .where(
            Incident.id == incident_id,
            Incident.organization_id == operator.organization_id,
        )
        .with_for_update()
    )
    if incident is None:
        raise IncidentNotFound("Incident not found.")
    return incident


def _record_incident_activity(
    session: Session,
    operator: AuthenticatedOperator,
    incident: Incident,
    action: str,
    details: dict,
) -> AuditRecord:
    record = AuditRecord(
        organization_id=operator.organization_id,
        actor_type="operator",
        actor_id=operator.operator_id,
        action=action,
        target_id=incident.id,
        details=details,
    )
    session.add(record)
    return record


def acknowledge_incident(
    session: Session,
    operator: AuthenticatedOperator,
    incident_id: UUID,
    *,
    note: str | None = None,
) -> Incident:
    """Move an open incident to investigation and atomically audit the action."""
    require_permission(operator.role, Permission.INCIDENT_MANAGE)
    incident = _get_incident_for_update(session, operator, incident_id)
    if incident.status != "open":
        raise IncidentStateConflict("Only open incidents can be acknowledged.")
    incident.status = "investigating"
    incident.updated_at = datetime.now(UTC)
    details = {"from_status": "open", "to_status": "investigating"}
    if note:
        details["note"] = note
    _record_incident_activity(
        session, operator, incident, "incident.acknowledged", details
    )
    try:
        session.commit()
    except Exception:
        session.rollback()
        raise
    return incident


def assign_incident(
    session: Session,
    operator: AuthenticatedOperator,
    incident_id: UUID,
    assignee_id: UUID,
) -> Incident:
    """Assign an incident to an active operator with membership in this tenant."""
    require_permission(operator.role, Permission.INCIDENT_MANAGE)
    incident = _get_incident_for_update(session, operator, incident_id)
    if incident.status == "resolved":
        raise IncidentStateConflict("Resolved incidents cannot be reassigned.")
    membership = session.scalar(
        select(OrganizationMembership).where(
            OrganizationMembership.organization_id == operator.organization_id,
            OrganizationMembership.operator_id == assignee_id,
            OrganizationMembership.is_active.is_(True),
        )
    )
    assignee = session.scalar(
        select(Operator).where(
            Operator.id == assignee_id,
            Operator.is_active.is_(True),
            Operator.revoked_at.is_(None),
        )
    )
    if membership is None or assignee is None:
        raise IncidentAssigneeNotFound(
            "Assignee is not an active member of this organization."
        )
    previous_assignee = incident.assigned_operator_id
    incident.assigned_operator_id = assignee_id
    incident.updated_at = datetime.now(UTC)
    _record_incident_activity(
        session,
        operator,
        incident,
        "incident.assigned",
        {
            "previous_assignee_id": (
                str(previous_assignee) if previous_assignee else None
            ),
            "assigned_operator_id": str(assignee_id),
        },
    )
    try:
        session.commit()
    except Exception:
        session.rollback()
        raise
    return incident


def resolve_incident(
    session: Session,
    operator: AuthenticatedOperator,
    incident_id: UUID,
    resolution_summary: str,
) -> Incident:
    """Resolve an investigated incident with a required analyst outcome."""
    require_permission(operator.role, Permission.INCIDENT_MANAGE)
    incident = _get_incident_for_update(session, operator, incident_id)
    if incident.status != "investigating":
        raise IncidentStateConflict(
            "Only incidents under investigation can be resolved."
        )
    now = datetime.now(UTC)
    incident.status = "resolved"
    incident.resolved_at = now
    incident.resolution_summary = resolution_summary
    incident.updated_at = now
    _record_incident_activity(
        session,
        operator,
        incident,
        "incident.resolved",
        {
            "from_status": "investigating",
            "to_status": "resolved",
            "resolution_summary": resolution_summary,
        },
    )
    try:
        session.commit()
    except Exception:
        session.rollback()
        raise
    return incident


def add_incident_investigation_note(
    session: Session,
    operator: AuthenticatedOperator,
    incident_id: UUID,
    note: str,
) -> AuditRecord:
    """Append an analyst note to the incident's immutable audit trail."""
    require_permission(operator.role, Permission.INCIDENT_MANAGE)
    incident = _get_incident_for_update(session, operator, incident_id)
    if incident.status == "resolved":
        raise IncidentStateConflict(
            "Resolved incidents cannot receive new investigation notes."
        )
    record = _record_incident_activity(
        session, operator, incident, "incident.note.added", {"note": note}
    )
    incident.updated_at = datetime.now(UTC)
    try:
        session.commit()
    except Exception:
        session.rollback()
        raise
    return record
