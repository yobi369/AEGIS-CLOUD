"""Pure fail-closed classification of broker restart evidence.

This module classifies durable facts only. It does not probe hosts, acquire leases,
change job state, launch work, or authorize reconciliation.
"""
from datetime import UTC, datetime
from enum import StrEnum
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from aegis_cloud.broker_job_state import BrokerJobState


class RecoveryDisposition(StrEnum):
    SAFE_QUEUED_NO_DISPATCH = "safe_queued_no_dispatch"
    INDETERMINATE = "indeterminate"
    ACTIVE_RESOURCE_OBSERVED = "active_resource_observed"
    TERMINAL_EVIDENCE_VERIFIED = "terminal_evidence_verified"
    REVIEW_REQUIRED = "review_required"


class TerminalRecoveryEvidence(BaseModel):
    """Identity-bound evidence supplied by a separately trusted verifier."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tenant_id: UUID
    job_id: UUID
    launch_attempt_id: UUID
    host_ref: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
    terminal_state: BrokerJobState
    independent_observer: bool
    integrity_verified: bool
    resource_absence_confirmed: bool
    observed_at: datetime


class RecoveryObservation(BaseModel):
    """Durable job and externally collected observation facts."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tenant_id: UUID
    job_id: UUID
    state: BrokerJobState
    dispatch_intent_present: bool
    launch_attempt_id: UUID | None = None
    expected_host_ref: str | None = Field(
        default=None, min_length=1, max_length=128,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]*$",
    )
    checked_at: datetime | None = None
    evidence_max_age_seconds: int = Field(default=60, ge=1, le=3600, strict=True)
    host_observation_available: bool = False
    active_resource_observed: bool = False
    terminal_evidence: TerminalRecoveryEvidence | None = None


_TERMINAL_STATES = frozenset({
    BrokerJobState.SUCCEEDED,
    BrokerJobState.FAILED,
    BrokerJobState.TIMED_OUT,
    BrokerJobState.TERMINATED,
})


def classify_recovery_observation(
    observation: RecoveryObservation,
) -> RecoveryDisposition:
    """Classify restart facts without changing state or authorizing side effects.

    A queued job with no committed dispatch intent is the only state classified
    as certainly undispatched. Any mismatch, missing evidence, or uncertainty
    fails closed. Terminal claims require independently verified, identity-bound
    evidence; termination additionally requires positive resource-absence proof.
    """
    if observation.state == BrokerJobState.QUEUED:
        if not observation.dispatch_intent_present:
            if observation.launch_attempt_id is None:
                return RecoveryDisposition.SAFE_QUEUED_NO_DISPATCH
            return RecoveryDisposition.REVIEW_REQUIRED
        return RecoveryDisposition.INDETERMINATE

    if observation.state == BrokerJobState.STARTING:
        return RecoveryDisposition.INDETERMINATE

    if observation.state == BrokerJobState.RUNNING:
        if not observation.host_observation_available:
            return RecoveryDisposition.INDETERMINATE
        if observation.active_resource_observed:
            return RecoveryDisposition.ACTIVE_RESOURCE_OBSERVED
        return RecoveryDisposition.INDETERMINATE

    if observation.state in _TERMINAL_STATES:
        evidence = observation.terminal_evidence
        if evidence is None or observation.launch_attempt_id is None:
            return RecoveryDisposition.REVIEW_REQUIRED
        if observation.checked_at is None:
            return RecoveryDisposition.REVIEW_REQUIRED
        if (
            observation.checked_at.tzinfo is None
            or evidence.observed_at.tzinfo is None
            or observation.checked_at.utcoffset() is None
            or evidence.observed_at.utcoffset() is None
        ):
            return RecoveryDisposition.REVIEW_REQUIRED
        age_seconds = (
            observation.checked_at.astimezone(UTC)
            - evidence.observed_at.astimezone(UTC)
        ).total_seconds()
        if age_seconds < 0 or age_seconds > observation.evidence_max_age_seconds:
            return RecoveryDisposition.REVIEW_REQUIRED

        identity_matches = (
            observation.dispatch_intent_present
            and observation.expected_host_ref is not None
            and evidence.tenant_id == observation.tenant_id
            and evidence.job_id == observation.job_id
            and evidence.launch_attempt_id == observation.launch_attempt_id
            and evidence.host_ref == observation.expected_host_ref
        )
        state_matches = evidence.terminal_state == observation.state
        trusted = evidence.independent_observer and evidence.integrity_verified
        termination_proved = (
            observation.state != BrokerJobState.TERMINATED
            or evidence.resource_absence_confirmed
        )
        if identity_matches and state_matches and trusted and termination_proved:
            return RecoveryDisposition.TERMINAL_EVIDENCE_VERIFIED
        return RecoveryDisposition.REVIEW_REQUIRED

    return RecoveryDisposition.REVIEW_REQUIRED
