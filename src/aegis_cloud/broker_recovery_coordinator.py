"""Fail-closed recovery planning without host-side side effects.

The planner translates already verified durable facts into an operator-facing
recommendation. It does not acquire leases, mutate job state, dispatch workloads,
signal processes, delete resources, or clear host quarantine.
"""
from datetime import UTC
from enum import StrEnum
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict

from aegis_cloud.broker_recovery_classification import (
    RecoveryDisposition,
    RecoveryObservation,
    classify_recovery_observation,
)
from aegis_cloud.broker_recovery_inventory_attestation import VerifiedRecoveryInventory


class RecoveryPlanAction(StrEnum):
    NO_DISPATCH_CONFIRMED = "no_dispatch_confirmed"
    PRESERVE_ACTIVE_RESOURCES = "preserve_active_resources"
    TERMINAL_EVIDENCE_ACCEPTED = "terminal_evidence_accepted"
    QUARANTINE_RECOMMENDED = "quarantine_recommended"
    MANUAL_REVIEW_REQUIRED = "manual_review_required"


class RecoveryPlan(BaseModel):
    """Immutable recommendation; all privileged side effects remain disabled."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    action: RecoveryPlanAction
    disposition: RecoveryDisposition
    tenant_id: UUID
    job_id: UUID
    host_ref: str | None
    reason_code: str
    may_dispatch: Literal[False] = False
    may_change_job_state: Literal[False] = False
    may_signal_processes: Literal[False] = False
    may_delete_resources: Literal[False] = False
    may_clear_quarantine: Literal[False] = False


def plan_broker_recovery(
    observation: RecoveryObservation,
    *,
    inventory: VerifiedRecoveryInventory | None = None,
) -> RecoveryPlan:
    """Return a conservative plan from classified job facts and optional inventory.

    An inventory report is considered only when its job, tenant, attempt and host
    identities match the durable observation and its observation time is fresh.
    Incomplete or ownership-ambiguous matching inventory recommends quarantine;
    it never authorizes cleanup or quarantine clearance.
    """
    disposition = classify_recovery_observation(observation)
    action = RecoveryPlanAction.MANUAL_REVIEW_REQUIRED
    reason = "recovery_facts_do_not_support_an_automated_disposition"

    if inventory is not None:
        identity_matches = (
            inventory.tenant_id == observation.tenant_id
            and inventory.job_id == observation.job_id
            and observation.launch_attempt_id is not None
            and inventory.launch_attempt_id == observation.launch_attempt_id
            and observation.expected_host_ref is not None
            and inventory.host_ref == observation.expected_host_ref
        )
        checked_at = observation.checked_at
        timestamps_aware = (
            checked_at is not None
            and checked_at.tzinfo is not None
            and checked_at.utcoffset() is not None
            and inventory.observed_at.tzinfo is not None
            and inventory.observed_at.utcoffset() is not None
            and inventory.verified_at.tzinfo is not None
            and inventory.verified_at.utcoffset() is not None
        )
        fresh = False
        if identity_matches and timestamps_aware:
            age = (
                checked_at.astimezone(UTC)
                - inventory.observed_at.astimezone(UTC)
            ).total_seconds()
            verified_age = (
                checked_at.astimezone(UTC)
                - inventory.verified_at.astimezone(UTC)
            ).total_seconds()
            fresh = (
                0 <= age <= observation.evidence_max_age_seconds
                and 0 <= verified_age <= observation.evidence_max_age_seconds
            )

        if identity_matches and fresh and (
            not inventory.inventory_complete
            or inventory.ownership_ambiguous
            or not inventory.all_resources_match_job
        ):
            action = RecoveryPlanAction.QUARANTINE_RECOMMENDED
            reason = "matching_inventory_is_incomplete_or_ownership_is_ambiguous"
        elif inventory is not None and not (identity_matches and fresh):
            action = RecoveryPlanAction.MANUAL_REVIEW_REQUIRED
            reason = "inventory_identity_or_freshness_does_not_match_durable_job_facts"

    if action == RecoveryPlanAction.MANUAL_REVIEW_REQUIRED and reason == (
        "recovery_facts_do_not_support_an_automated_disposition"
    ):
        if disposition == RecoveryDisposition.SAFE_QUEUED_NO_DISPATCH:
            action = RecoveryPlanAction.NO_DISPATCH_CONFIRMED
            reason = "queued_job_has_no_committed_dispatch_intent_or_launch_attempt"
        elif disposition == RecoveryDisposition.ACTIVE_RESOURCE_OBSERVED:
            action = RecoveryPlanAction.PRESERVE_ACTIVE_RESOURCES
            reason = "active_resource_is_observed_and_must_not_be_reaped"
        elif disposition == RecoveryDisposition.TERMINAL_EVIDENCE_VERIFIED:
            action = RecoveryPlanAction.TERMINAL_EVIDENCE_ACCEPTED
            reason = "identity_bound_fresh_terminal_evidence_passed_classification"

    return RecoveryPlan(
        action=action,
        disposition=disposition,
        tenant_id=observation.tenant_id,
        job_id=observation.job_id,
        host_ref=observation.expected_host_ref,
        reason_code=reason,
    )
