from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from pydantic import ValidationError

from aegis_cloud.broker_job_state import BrokerJobState
from aegis_cloud.broker_recovery_classification import (
    RecoveryObservation,
    TerminalRecoveryEvidence,
)
from aegis_cloud.broker_recovery_coordinator import (
    RecoveryPlan,
    RecoveryPlanAction,
    plan_broker_recovery,
)
from aegis_cloud.broker_recovery_inventory_attestation import VerifiedRecoveryInventory


def make_observation(**overrides):
    values = {
        "tenant_id": uuid4(),
        "job_id": uuid4(),
        "state": BrokerJobState.RUNNING,
        "dispatch_intent_present": True,
        "launch_attempt_id": uuid4(),
        "expected_host_ref": "host-a",
        "checked_at": datetime.now(UTC),
        "host_observation_available": True,
        "active_resource_observed": True,
    }
    values.update(overrides)
    return RecoveryObservation(**values)


def make_inventory(observation, **overrides):
    values = {
        "tenant_id": observation.tenant_id,
        "job_id": observation.job_id,
        "launch_attempt_id": observation.launch_attempt_id,
        "host_ref": observation.expected_host_ref,
        "observer_id": "observer-a",
        "key_id": "key-a",
        "observed_at": observation.checked_at - timedelta(seconds=2),
        "verified_at": observation.checked_at - timedelta(seconds=1),
        "inventory_complete": True,
        "resource_count": 1,
        "resource_absence_confirmed": False,
        "all_resources_match_job": True,
        "ownership_ambiguous": False,
    }
    values.update(overrides)
    return VerifiedRecoveryInventory(**values)


def test_queued_job_without_dispatch_is_only_marked_as_not_dispatched():
    observation = make_observation(
        state=BrokerJobState.QUEUED,
        dispatch_intent_present=False,
        launch_attempt_id=None,
        expected_host_ref=None,
        host_observation_available=False,
        active_resource_observed=False,
    )
    plan = plan_broker_recovery(observation)
    assert plan.action == RecoveryPlanAction.NO_DISPATCH_CONFIRMED
    assert plan.may_dispatch is False
    assert plan.may_change_job_state is False


def test_active_resource_is_preserved_without_cleanup_authority():
    observation = make_observation()
    plan = plan_broker_recovery(observation)
    assert plan.action == RecoveryPlanAction.PRESERVE_ACTIVE_RESOURCES
    assert plan.may_signal_processes is False
    assert plan.may_delete_resources is False


@pytest.mark.parametrize(
    "inventory_changes",
    [
        {"inventory_complete": False},
        {"ownership_ambiguous": True},
        {"all_resources_match_job": False},
    ],
)
def test_incomplete_or_ambiguous_matching_inventory_recommends_quarantine(
    inventory_changes,
):
    observation = make_observation()
    inventory = make_inventory(observation, **inventory_changes)
    plan = plan_broker_recovery(observation, inventory=inventory)
    assert plan.action == RecoveryPlanAction.QUARANTINE_RECOMMENDED
    assert plan.may_clear_quarantine is False
    assert plan.may_delete_resources is False


def test_inventory_for_different_job_cannot_influence_recovery_plan():
    observation = make_observation()
    inventory = make_inventory(observation, job_id=uuid4())
    plan = plan_broker_recovery(observation, inventory=inventory)
    assert plan.action == RecoveryPlanAction.MANUAL_REVIEW_REQUIRED
    assert plan.reason_code == (
        "inventory_identity_or_freshness_does_not_match_durable_job_facts"
    )


def test_stale_inventory_cannot_influence_recovery_plan():
    observation = make_observation()
    inventory = make_inventory(
        observation,
        observed_at=observation.checked_at
        - timedelta(seconds=observation.evidence_max_age_seconds + 1),
    )
    plan = plan_broker_recovery(observation, inventory=inventory)
    assert plan.action == RecoveryPlanAction.MANUAL_REVIEW_REQUIRED


def test_no_recovery_plan_enables_privileged_side_effects():
    observation = make_observation()
    plan = plan_broker_recovery(
        observation,
        inventory=make_inventory(observation, ownership_ambiguous=True),
    )
    assert not any(
        (
            plan.may_dispatch,
            plan.may_change_job_state,
            plan.may_signal_processes,
            plan.may_delete_resources,
            plan.may_clear_quarantine,
        )
    )

def test_terminal_plan_requires_classifier_accepted_identity_bound_evidence():
    observation = make_observation(
        state=BrokerJobState.SUCCEEDED,
        checked_at=datetime.now(UTC),
        host_observation_available=False,
        active_resource_observed=False,
    )
    evidence = TerminalRecoveryEvidence(
        tenant_id=observation.tenant_id,
        job_id=observation.job_id,
        launch_attempt_id=observation.launch_attempt_id,
        host_ref=observation.expected_host_ref,
        terminal_state=BrokerJobState.SUCCEEDED,
        independent_observer=True,
        integrity_verified=True,
        resource_absence_confirmed=False,
        observed_at=observation.checked_at - timedelta(seconds=2),
    )
    observation = observation.model_copy(update={"terminal_evidence": evidence})
    plan = plan_broker_recovery(observation)
    assert plan.action == RecoveryPlanAction.TERMINAL_EVIDENCE_ACCEPTED
    assert plan.may_change_job_state is False
    assert plan.may_delete_resources is False


def test_future_dated_inventory_is_rejected():
    observation = make_observation()
    inventory = make_inventory(
        observation,
        observed_at=observation.checked_at + timedelta(seconds=1),
    )
    plan = plan_broker_recovery(observation, inventory=inventory)
    assert plan.action == RecoveryPlanAction.MANUAL_REVIEW_REQUIRED

def test_recovery_plan_model_rejects_privileged_permissions():
    observation = make_observation()
    with pytest.raises(ValidationError):
        RecoveryPlan(
            action=RecoveryPlanAction.MANUAL_REVIEW_REQUIRED,
            disposition=plan_broker_recovery(observation).disposition,
            tenant_id=observation.tenant_id,
            job_id=observation.job_id,
            host_ref=observation.expected_host_ref,
            reason_code="test",
            may_delete_resources=True,
        )

@pytest.mark.parametrize(
    "identity_change",
    [
        {"tenant_id": uuid4()},
        {"launch_attempt_id": uuid4()},
        {"host_ref": "host-b"},
    ],
)
def test_inventory_identity_mismatch_requires_manual_review(identity_change):
    observation = make_observation()
    inventory = make_inventory(observation, **identity_change)
    plan = plan_broker_recovery(observation, inventory=inventory)
    assert plan.action == RecoveryPlanAction.MANUAL_REVIEW_REQUIRED


def test_complete_matching_inventory_does_not_authorize_active_resource_cleanup():
    observation = make_observation()
    inventory = make_inventory(observation)
    plan = plan_broker_recovery(observation, inventory=inventory)
    assert plan.action == RecoveryPlanAction.PRESERVE_ACTIVE_RESOURCES
    assert plan.may_signal_processes is False
    assert plan.may_delete_resources is False
