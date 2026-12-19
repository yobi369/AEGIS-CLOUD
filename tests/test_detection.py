from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest

from aegis_cloud.detection import (
    BRUTE_FORCE_RULE_ID,
    detect_suspicious_activity,
    normalize_event,
)


def make_event(org_id, *, minutes=0, source_ip="203.0.113.10", event_type="auth.login.failed"):
    return SimpleNamespace(
        organization_id=org_id,
        event_id=uuid4(),
        agent_id=uuid4(),
        event_type=event_type,
        occurred_at=datetime(2026, 11, 25, 10, 0, tzinfo=UTC) + timedelta(minutes=minutes),
        payload={"source_ip": source_ip},
    )


def test_detects_five_failed_logins_with_evidence():
    org_id = uuid4()
    events = [make_event(org_id, minutes=index) for index in range(5)]

    alerts = detect_suspicious_activity(org_id, events)

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.rule_id == BRUTE_FORCE_RULE_ID
    assert alert.severity == "medium"
    assert alert.confidence == "moderate"
    assert alert.evidence_count == 5
    assert set(alert.evidence_event_ids) == {event.event_id for event in events}
    assert "not" not in alert.summary.lower()  # wording is a lead, not a verdict


def test_does_not_alert_below_threshold_or_outside_window():
    org_id = uuid4()
    below_threshold = [make_event(org_id, minutes=index) for index in range(4)]
    outside_window = [make_event(org_id, minutes=index * 11) for index in range(5)]

    assert detect_suspicious_activity(org_id, below_threshold) == []
    assert detect_suspicious_activity(org_id, outside_window) == []


def test_tenant_isolation_ignores_other_organizations():
    org_id, other_org = uuid4(), uuid4()
    events = [make_event(other_org, minutes=index) for index in range(5)]

    assert detect_suspicious_activity(org_id, events) == []


def test_invalid_ip_and_unrelated_event_types_are_not_used():
    org_id = uuid4()
    events = [make_event(org_id, minutes=index, source_ip="not-an-ip") for index in range(5)]
    events.extend(
        make_event(org_id, minutes=index, event_type="network.flow.observed")
        for index in range(5)
    )

    assert detect_suspicious_activity(org_id, events) == []
    assert normalize_event(events[0]).source_ip is None


def test_normalization_rejects_naive_timestamps():
    event = make_event(uuid4())
    event.occurred_at = datetime(2026, 11, 25, 10, 0)

    with pytest.raises(ValueError, match="timezone-aware"):
        normalize_event(event)


def test_fingerprint_is_stable_for_same_evidence():
    org_id = uuid4()
    events = [make_event(org_id, minutes=index) for index in range(5)]

    first = detect_suspicious_activity(org_id, events)
    second = detect_suspicious_activity(org_id, list(reversed(events)))

    assert first[0].fingerprint == second[0].fingerprint
