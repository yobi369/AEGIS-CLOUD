"""Tenant-scoped operator services with atomic audit attribution."""

from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from aegis_cloud.authorization import Permission, require_permission
from aegis_cloud.detection import detect_suspicious_activity
from aegis_cloud.models import Agent, AuditRecord, SecurityAlert, TelemetryEvent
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
