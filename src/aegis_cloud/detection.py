"""Deterministic, explainable detection rules for untrusted telemetry.

This module is deliberately side-effect free. It evaluates already tenant-scoped
events and returns investigation leads; it does not confirm compromise or trigger
remediation.
"""

from __future__ import annotations

import hashlib
import ipaddress
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol
from uuid import UUID

FAILED_LOGIN_EVENT = "auth.login.failed"
BRUTE_FORCE_RULE_ID = "AUTH-001"
BRUTE_FORCE_THRESHOLD = 5
BRUTE_FORCE_WINDOW = timedelta(minutes=10)


class TelemetryLike(Protocol):
    organization_id: UUID
    event_id: UUID
    agent_id: UUID
    event_type: str
    occurred_at: datetime
    payload: dict


@dataclass(frozen=True, slots=True)
class SecurityObservation:
    """Minimal normalized view of one stored telemetry event."""

    organization_id: UUID
    event_id: UUID
    agent_id: UUID
    event_type: str
    occurred_at: datetime
    source_ip: str | None


@dataclass(frozen=True, slots=True)
class DetectionAlert:
    """Evidence-linked alert; an alert is not a confirmed incident."""

    fingerprint: str
    rule_id: str
    rule_name: str
    organization_id: UUID
    severity: str
    confidence: str
    summary: str
    first_seen: datetime
    last_seen: datetime
    evidence_event_ids: tuple[UUID, ...]
    evidence_count: int


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("event timestamps must be timezone-aware")
    return value.astimezone(UTC)


def normalize_event(event: TelemetryLike) -> SecurityObservation | None:
    """Extract only the fields needed by v0.1 rules; ignore malformed indicators."""
    if event.event_type != FAILED_LOGIN_EVENT:
        return None

    raw_ip = event.payload.get("source_ip")
    source_ip = None
    if isinstance(raw_ip, str):
        try:
            source_ip = str(ipaddress.ip_address(raw_ip))
        except ValueError:
            source_ip = None

    return SecurityObservation(
        organization_id=event.organization_id,
        event_id=event.event_id,
        agent_id=event.agent_id,
        event_type=event.event_type,
        occurred_at=_utc(event.occurred_at),
        source_ip=source_ip,
    )


def detect_suspicious_activity(
    organization_id: UUID,
    events: list[TelemetryLike],
) -> list[DetectionAlert]:
    """Detect repeated failed logins from one IP within a tenant-local time window.

    A qualifying cluster contains at least five distinct events within ten
    minutes. Events without a valid source IP are not used by this rule. The
    evaluator ignores records outside the requested organization.
    """
    normalized = [
        observation
        for event in events
        if (observation := normalize_event(event)) is not None
        and observation.organization_id == organization_id
        and observation.source_ip is not None
    ]
    groups: dict[str, list[SecurityObservation]] = {}
    for observation in normalized:
        groups.setdefault(observation.source_ip or "", []).append(observation)

    alerts: list[DetectionAlert] = []
    for source_ip, observations in groups.items():
        ordered = sorted(
            observations, key=lambda item: (item.occurred_at, str(item.event_id))
        )
        left = 0
        emitted: set[tuple[UUID, ...]] = set()
        for right, current in enumerate(ordered):
            while (
                left < right
                and current.occurred_at - ordered[left].occurred_at > BRUTE_FORCE_WINDOW
            ):
                left += 1
            cluster = ordered[left : right + 1]
            if len(cluster) < BRUTE_FORCE_THRESHOLD:
                continue
            evidence = tuple(sorted({item.event_id for item in cluster}, key=str))
            if evidence in emitted:
                continue
            emitted.add(evidence)
            first_seen = min(item.occurred_at for item in cluster)
            last_seen = max(item.occurred_at for item in cluster)
            material = (
                f"{organization_id}:{BRUTE_FORCE_RULE_ID}:{source_ip}:"
                f"{first_seen.isoformat()}:{','.join(map(str, evidence))}"
            )
            fingerprint = hashlib.sha256(material.encode("utf-8")).hexdigest()
            alerts.append(
                DetectionAlert(
                    fingerprint=fingerprint,
                    rule_id=BRUTE_FORCE_RULE_ID,
                    rule_name="Repeated failed authentication",
                    organization_id=organization_id,
                    severity="medium",
                    confidence="moderate",
                    summary=(
                        f"{len(evidence)} failed authentication attempts from one "
                        "source address occurred within ten minutes"
                    ),
                    first_seen=first_seen,
                    last_seen=last_seen,
                    evidence_event_ids=evidence,
                    evidence_count=len(evidence),
                )
            )
    return sorted(alerts, key=lambda alert: (alert.first_seen, alert.fingerprint))
