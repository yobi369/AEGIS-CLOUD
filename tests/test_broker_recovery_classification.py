"""Unit tests for fail-closed broker recovery evidence classification."""
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from aegis_cloud.broker_job_state import BrokerJobState
from aegis_cloud.broker_recovery_classification import (
    RecoveryDisposition,
    RecoveryObservation,
    TerminalRecoveryEvidence,
    classify_recovery_observation,
)


def observation(**overrides):
    values = {
        "tenant_id": uuid4(),
        "job_id": uuid4(),
        "state": BrokerJobState.QUEUED,
        "dispatch_intent_present": False,
        "expected_host_ref": "host-test-01",
        "checked_at": datetime.now(UTC),
        "evidence_max_age_seconds": 60,
    }
    values.update(overrides)
    return RecoveryObservation(**values)


def terminal_evidence(obs, **overrides):
    values = {
        "tenant_id": obs.tenant_id,
        "job_id": obs.job_id,
        "launch_attempt_id": obs.launch_attempt_id,
        "host_ref": "host-test-01",
        "terminal_state": obs.state,
        "independent_observer": True,
        "integrity_verified": True,
        "resource_absence_confirmed": True,
        "observed_at": obs.checked_at or datetime.now(UTC),
    }
    values.update(overrides)
    return TerminalRecoveryEvidence(**values)


def test_queued_without_dispatch_intent_is_the_only_safe_undispatched_case():
    result = classify_recovery_observation(observation())
    assert result == RecoveryDisposition.SAFE_QUEUED_NO_DISPATCH


@pytest.mark.parametrize(
    "state,intent",
    [
        (BrokerJobState.QUEUED, True),
        (BrokerJobState.STARTING, True),
        (BrokerJobState.STARTING, False),
    ],
)
def test_dispatch_boundary_uncertainty_fails_closed(state, intent):
    result = classify_recovery_observation(
        observation(state=state, dispatch_intent_present=intent)
    )
    assert result == RecoveryDisposition.INDETERMINATE


def test_queued_without_intent_but_with_attempt_identity_requires_review():
    result = classify_recovery_observation(
        observation(launch_attempt_id=uuid4())
    )
    assert result == RecoveryDisposition.REVIEW_REQUIRED


def test_running_without_host_observation_is_indeterminate():
    result = classify_recovery_observation(
        observation(
            state=BrokerJobState.RUNNING,
            dispatch_intent_present=True,
            launch_attempt_id=uuid4(),
            host_observation_available=False,
        )
    )
    assert result == RecoveryDisposition.INDETERMINATE


def test_running_with_observed_active_resource_is_not_terminal():
    result = classify_recovery_observation(
        observation(
            state=BrokerJobState.RUNNING,
            dispatch_intent_present=True,
            launch_attempt_id=uuid4(),
            host_observation_available=True,
            active_resource_observed=True,
        )
    )
    assert result == RecoveryDisposition.ACTIVE_RESOURCE_OBSERVED


@pytest.mark.parametrize(
    "state",
    [
        BrokerJobState.SUCCEEDED,
        BrokerJobState.FAILED,
        BrokerJobState.TIMED_OUT,
        BrokerJobState.TERMINATED,
    ],
)
def test_terminal_state_requires_identity_bound_independent_evidence(state):
    obs = observation(
        state=state,
        dispatch_intent_present=True,
        launch_attempt_id=uuid4(),
    )
    obs = obs.model_copy(update={"terminal_evidence": terminal_evidence(obs)})
    assert classify_recovery_observation(obs) == RecoveryDisposition.TERMINAL_EVIDENCE_VERIFIED


@pytest.mark.parametrize(
    "evidence_changes",
    [
        {"tenant_id": uuid4()},
        {"job_id": uuid4()},
        {"launch_attempt_id": uuid4()},
        {"host_ref": "different-host"},
        {"independent_observer": False},
        {"integrity_verified": False},
        {"terminal_state": BrokerJobState.FAILED},
    ],
)
def test_mismatched_or_untrusted_terminal_evidence_requires_review(evidence_changes):
    obs = observation(
        state=BrokerJobState.SUCCEEDED,
        dispatch_intent_present=True,
        launch_attempt_id=uuid4(),
    )
    evidence = terminal_evidence(obs, **evidence_changes)
    obs = obs.model_copy(update={"terminal_evidence": evidence})
    assert classify_recovery_observation(obs) == RecoveryDisposition.REVIEW_REQUIRED


def test_termination_requires_positive_resource_absence_evidence():
    obs = observation(
        state=BrokerJobState.TERMINATED,
        dispatch_intent_present=True,
        launch_attempt_id=uuid4(),
    )
    evidence = terminal_evidence(obs, resource_absence_confirmed=False)
    obs = obs.model_copy(update={"terminal_evidence": evidence})
    assert classify_recovery_observation(obs) == RecoveryDisposition.REVIEW_REQUIRED


def test_terminal_state_without_evidence_requires_review():
    obs = observation(
        state=BrokerJobState.SUCCEEDED,
        dispatch_intent_present=True,
        launch_attempt_id=uuid4(),
    )
    assert classify_recovery_observation(obs) == RecoveryDisposition.REVIEW_REQUIRED


def test_recovery_observation_rejects_unknown_fields():
    with pytest.raises(ValueError):
        observation(untrusted_instruction="execute this")



def test_terminal_evidence_requires_a_durable_expected_host_binding():
    obs = observation(
        state=BrokerJobState.SUCCEEDED,
        dispatch_intent_present=True,
        launch_attempt_id=uuid4(),
        expected_host_ref=None,
    )
    obs = obs.model_copy(update={"terminal_evidence": terminal_evidence(obs)})
    assert classify_recovery_observation(obs) == RecoveryDisposition.REVIEW_REQUIRED


def test_terminal_evidence_cannot_claim_completion_without_dispatch_intent():
    obs = observation(
        state=BrokerJobState.SUCCEEDED,
        dispatch_intent_present=False,
        launch_attempt_id=uuid4(),
    )
    obs = obs.model_copy(update={"terminal_evidence": terminal_evidence(obs)})
    assert classify_recovery_observation(obs) == RecoveryDisposition.REVIEW_REQUIRED


def test_terminal_evidence_rejects_malformed_host_reference():
    with pytest.raises(ValueError):
        terminal_evidence(observation(), host_ref="../untrusted-host")



def test_terminal_evidence_older_than_freshness_window_requires_review():
    obs = observation(
        state=BrokerJobState.SUCCEEDED,
        dispatch_intent_present=True,
        launch_attempt_id=uuid4(),
    )
    evidence = terminal_evidence(
        obs, observed_at=obs.checked_at - timedelta(seconds=61)
    )
    obs = obs.model_copy(update={"terminal_evidence": evidence})
    assert classify_recovery_observation(obs) == RecoveryDisposition.REVIEW_REQUIRED


def test_terminal_evidence_from_the_future_requires_review():
    obs = observation(
        state=BrokerJobState.SUCCEEDED,
        dispatch_intent_present=True,
        launch_attempt_id=uuid4(),
    )
    evidence = terminal_evidence(
        obs, observed_at=obs.checked_at + timedelta(seconds=1)
    )
    obs = obs.model_copy(update={"terminal_evidence": evidence})
    assert classify_recovery_observation(obs) == RecoveryDisposition.REVIEW_REQUIRED


def test_terminal_evidence_requires_timezone_aware_timestamps():
    obs = observation(
        state=BrokerJobState.SUCCEEDED,
        dispatch_intent_present=True,
        launch_attempt_id=uuid4(),
    )
    evidence = terminal_evidence(
        obs, observed_at=obs.checked_at.replace(tzinfo=None)
    )
    obs = obs.model_copy(update={"terminal_evidence": evidence})
    assert classify_recovery_observation(obs) == RecoveryDisposition.REVIEW_REQUIRED


def test_terminal_evidence_requires_a_trusted_evaluation_timestamp():
    obs = observation(
        state=BrokerJobState.SUCCEEDED,
        dispatch_intent_present=True,
        launch_attempt_id=uuid4(),
    )
    evidence = terminal_evidence(obs)
    obs = obs.model_copy(
        update={"checked_at": None, "terminal_evidence": evidence}
    )
    assert classify_recovery_observation(obs) == RecoveryDisposition.REVIEW_REQUIRED


def test_terminal_evidence_freshness_policy_cannot_be_relaxed():
    with pytest.raises(ValueError):
        observation(evidence_max_age_seconds=61)
