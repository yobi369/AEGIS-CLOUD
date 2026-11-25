"""Versioned, bounded telemetry request and response schemas."""

import json
from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

MAX_EVENT_PAYLOAD_BYTES = 262_144


class TelemetryEventCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: UUID
    schema_version: Literal[1]
    event_type: str = Field(min_length=1, max_length=100, pattern=r"^[a-zA-Z0-9._:-]+$")
    occurred_at: datetime
    payload: dict[str, Any]

    @field_validator("occurred_at")
    @classmethod
    def require_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("occurred_at must include a timezone")
        return value

    @field_validator("payload")
    @classmethod
    def require_json_object_within_limit(cls, value: dict[str, Any]) -> dict[str, Any]:
        try:
            encoded = json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise ValueError("payload must contain JSON-compatible values") from exc
        if len(encoded) > MAX_EVENT_PAYLOAD_BYTES:
            raise ValueError(f"payload exceeds the {MAX_EVENT_PAYLOAD_BYTES}-byte limit")
        return value


class TelemetryEventAccepted(BaseModel):
    accepted: Literal[True] = True
    event_id: UUID


class AgentRevoked(BaseModel):
    revoked: Literal[True] = True
    agent_id: UUID


class AgentSummary(BaseModel):
    agent_id: UUID
    name: str
    created_at: datetime
    revoked_at: datetime | None
    credential_status: Literal["active", "revoked"]


class AgentPage(BaseModel):
    items: list[AgentSummary]
    total: int
    limit: int
    offset: int


class AuditRecordRead(BaseModel):
    audit_id: UUID
    actor_type: str
    actor_id: UUID
    action: str
    target_id: UUID
    details: dict[str, Any]
    created_at: datetime


class AuditRecordPage(BaseModel):
    items: list[AuditRecordRead]
    total: int
    limit: int
    offset: int


class TelemetryEventRead(BaseModel):
    event_id: UUID
    agent_id: UUID
    schema_version: int
    event_type: str
    occurred_at: datetime
    received_at: datetime
    payload: dict[str, Any]


class TelemetryEventPage(BaseModel):
    items: list[TelemetryEventRead]
    total: int
    limit: int
    offset: int


class DashboardEventSummary(BaseModel):
    event_id: UUID
    agent_id: UUID
    event_type: str
    occurred_at: datetime
    received_at: datetime


class DashboardAuditSummary(BaseModel):
    audit_id: UUID
    actor_type: str
    action: str
    target_id: UUID
    created_at: datetime


class DashboardOverview(BaseModel):
    generated_at: datetime
    window_start: datetime
    total_agents: int
    active_agents: int
    revoked_agents: int
    total_events: int
    events_last_24_hours: int
    total_audit_records: int
    recent_events: list[DashboardEventSummary]
    recent_audit_activity: list[DashboardAuditSummary]


class SecurityAlertRead(BaseModel):
    alert_id: UUID
    fingerprint: str
    rule_id: str
    rule_name: str
    severity: Literal["low", "medium", "high", "critical"]
    confidence: str
    summary: str
    status: Literal["open", "acknowledged", "resolved"]
    first_seen: datetime
    last_seen: datetime
    evidence_event_ids: list[UUID]
    evidence_count: int
    assigned_operator_id: UUID | None
    resolved_at: datetime | None
    resolution_summary: str | None
    created_at: datetime
    updated_at: datetime


class SecurityAlertPage(BaseModel):
    items: list[SecurityAlertRead]
    total: int
    limit: int
    offset: int


class AlertAcknowledgeRequest(BaseModel):
    note: str | None = Field(default=None, max_length=2000)


class AlertAssignRequest(BaseModel):
    operator_id: UUID


class AlertResolveRequest(BaseModel):
    resolution_summary: str = Field(min_length=10, max_length=2000)


class AlertNoteRequest(BaseModel):
    note: str = Field(min_length=1, max_length=2000)


class AlertActivityRead(BaseModel):
    activity_id: UUID
    actor_type: str
    actor_id: UUID
    action: str
    details: dict[str, Any]
    created_at: datetime


class AlertActivityPage(BaseModel):
    items: list[AlertActivityRead]
    total: int


class IncidentRead(BaseModel):
    incident_id: UUID
    title: str
    summary: str
    severity: Literal["low", "medium", "high", "critical"]
    confidence: str
    status: Literal["open", "investigating", "resolved"]
    correlation_window_start: datetime
    correlation_window_end: datetime
    first_seen: datetime
    last_seen: datetime
    alert_ids: list[UUID]
    assigned_operator_id: UUID | None = None
    resolved_at: datetime | None = None
    resolution_summary: str | None = None
    created_at: datetime
    updated_at: datetime


class IncidentPage(BaseModel):
    items: list[IncidentRead]
    total: int
    limit: int
    offset: int


class IncidentTimelineEntry(BaseModel):
    entry_id: UUID
    entry_type: Literal["telemetry_event", "alert_activity", "incident_activity"]
    occurred_at: datetime
    action: str
    summary: str
    actor_type: str | None = None
    actor_id: UUID | None = None
    agent_id: UUID | None = None
    alert_id: UUID | None = None
    event_id: UUID | None = None
    details: dict[str, Any] = Field(default_factory=dict)


class IncidentTimelinePage(BaseModel):
    items: list[IncidentTimelineEntry]
    total: int
    limit: int
    offset: int


class IncidentAcknowledgeRequest(BaseModel):
    note: str | None = Field(default=None, max_length=2000)


class IncidentAssignRequest(BaseModel):
    operator_id: UUID


class IncidentResolveRequest(BaseModel):
    resolution_summary: str = Field(min_length=10, max_length=2000)


class IncidentNoteRequest(BaseModel):
    note: str = Field(min_length=1, max_length=2000)
