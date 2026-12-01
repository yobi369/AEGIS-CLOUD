"""Evidence-backed coordination for indeterminate broker jobs.

This coordinator only leases, records evidence, classifies, and quarantines.
It never dispatches, cleans up, changes job state, or clears quarantine.
"""
from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Callable, Protocol
from uuid import UUID

from pydantic import BaseModel, ConfigDict

from aegis_cloud.broker_host_quarantine_model import BrokerHostQuarantine
from aegis_cloud.broker_job_persistence_model import BrokerJob
from aegis_cloud.broker_job_state import BrokerJobState
from aegis_cloud.broker_recovery_classification import (
    RecoveryDisposition,
    RecoveryObservation,
    classify_recovery_observation,
)
from aegis_cloud.sql_broker_host_quarantine_store import (
    HostQuarantineReason,
    HostQuarantineRecord,
    SqlBrokerHostQuarantineStore,
)
from aegis_cloud.sql_broker_recovery_evidence_store import (
    RecoveryEvidenceInput,
    RecoveryEvidenceRecord,
    RecoveryEvidenceType,
    RecoveryEvidenceVerification,
    SqlBrokerRecoveryEvidenceStore,
)
from aegis_cloud.sql_broker_recovery_lease_store import (
    BrokerRecoveryLeaseRecord,
    SqlBrokerRecoveryLeaseStore,
)
from sqlalchemy import select
from sqlalchemy.orm import Session


class BrokerRecoveryCoordinatorError(ValueError):
    """Raised when recovery coordination input or durable state is inconsistent."""


class RecoveryCoordinationStatus(StrEnum):
    LEASE_HELD = "lease_held"
    QUARANTINED = "quarantined"


class RecoveryCoordinationResult(BaseModel):
    """Immutable result of one leased evidence-and-quarantine operation."""

    model_config = ConfigDict(extra="forbid", frozen=True, arbitrary_types_allowed=True)

    status: RecoveryCoordinationStatus
    disposition: RecoveryDisposition
    lease: BrokerRecoveryLeaseRecord | None = None
    evidence_record: RecoveryEvidenceRecord | None = None
    evidence_verification: RecoveryEvidenceVerification | None = None
    quarantine: HostQuarantineRecord | None = None


class RecoveryLeaseStore(Protocol):
    def acquire(
        self,
        *,
        tenant_id: UUID,
        job_id: UUID,
        owner_id: UUID,
        lease_seconds: int = 30,
    ) -> BrokerRecoveryLeaseRecord | None: ...


class RecoveryEvidenceStore(Protocol):
    def append(
        self,
        *,
        tenant_id: UUID,
        job_id: UUID,
        evidence: RecoveryEvidenceInput,
    ) -> RecoveryEvidenceRecord: ...

    def verify(
        self, *, tenant_id: UUID, job_id: UUID
    ) -> RecoveryEvidenceVerification: ...


class HostQuarantineStore(Protocol):
    def quarantine(
        self,
        *,
        host_ref: str,
        tenant_id: UUID,
        job_id: UUID,
        launch_attempt_id: UUID,
        reason_code: HostQuarantineReason,
        evidence_hash: str | None,
    ) -> HostQuarantineRecord: ...


class BrokerRecoveryCoordinator:
    """Coordinate one recovery lease, evidence append, verification, and quarantine."""

    def __init__(
        self,
        *,
        lease_store: RecoveryLeaseStore,
        evidence_store: RecoveryEvidenceStore,
        quarantine_store: HostQuarantineStore,
        job_state_lookup: Callable[[UUID, UUID], BrokerJobState | None],
    ) -> None:
        self._leases = lease_store
        self._evidence = evidence_store
        self._quarantines = quarantine_store
        self._job_state_lookup = job_state_lookup

    @classmethod
    def for_session(cls, session: Session) -> BrokerRecoveryCoordinator:
        """Wire PostgreSQL stores into the caller's existing transaction."""
        def job_state_lookup(tenant_id: UUID, job_id: UUID):
            value = session.scalar(
                select(BrokerJob.state).where(
                    BrokerJob.tenant_id == tenant_id,
                    BrokerJob.id == job_id,
                )
            )
            return BrokerJobState(value) if value is not None else None

        return cls(
            lease_store=SqlBrokerRecoveryLeaseStore(session),
            evidence_store=SqlBrokerRecoveryEvidenceStore(session),
            quarantine_store=SqlBrokerHostQuarantineStore(session),
            job_state_lookup=job_state_lookup,
        )

    @staticmethod
    def _reason(
        *,
        observation: RecoveryObservation,
        evidence: RecoveryEvidenceInput,
        verification: RecoveryEvidenceVerification,
    ) -> HostQuarantineReason:
        if not verification.valid:
            return HostQuarantineReason.EVIDENCE_INTEGRITY_FAILURE
        data = evidence.evidence_data
        if data.get("observer_trusted") is False:
            return HostQuarantineReason.OBSERVER_UNTRUSTED
        if data.get("inventory_complete") is False:
            return HostQuarantineReason.INVENTORY_INCOMPLETE
        if data.get("ownership_ambiguous") is True:
            return HostQuarantineReason.OWNERSHIP_AMBIGUOUS
        if (
            data.get("active_resources_observed") is True
            or observation.active_resource_observed
        ):
            return HostQuarantineReason.ACTIVE_RESOURCES_OBSERVED
        if data.get("teardown_verified") is not True:
            return HostQuarantineReason.TEARDOWN_UNVERIFIED
        return HostQuarantineReason.OPERATOR_REVIEW_REQUIRED

    def coordinate(
        self,
        *,
        tenant_id: UUID,
        job_id: UUID,
        owner_id: UUID,
        observation: RecoveryObservation,
        evidence: RecoveryEvidenceInput,
        lease_seconds: int = 30,
    ) -> RecoveryCoordinationResult:
        """Acquire a fence, append and verify evidence, then quarantine the host.

        The caller must commit the transaction before treating the returned
        lease/quarantine as durable. A held lease causes no evidence append or
        quarantine write. The lease remains active; the caller must renew or
        release it using the returned fencing token.
        """
        if observation.tenant_id != tenant_id or observation.job_id != job_id:
            raise BrokerRecoveryCoordinatorError(
                "recovery observation identity does not match requested job"
            )
        if observation.state != BrokerJobState.INDETERMINATE:
            raise BrokerRecoveryCoordinatorError(
                "recovery coordinator accepts only indeterminate jobs"
            )
        if observation.launch_attempt_id is None:
            raise BrokerRecoveryCoordinatorError(
                "indeterminate recovery requires a launch attempt identity"
            )
        if observation.expected_host_ref is None:
            raise BrokerRecoveryCoordinatorError(
                "indeterminate recovery requires a pinned expected host"
            )
        if evidence.evidence_type not in {
            RecoveryEvidenceType.HOST_OBSERVATION,
            RecoveryEvidenceType.RESOURCE_INVENTORY,
        }:
            raise BrokerRecoveryCoordinatorError(
                "recovery coordinator accepts only host or resource inventory evidence"
            )
        if (
            evidence.launch_attempt_id != observation.launch_attempt_id
            or evidence.source_ref != observation.expected_host_ref
        ):
            raise BrokerRecoveryCoordinatorError(
                "recovery evidence is not bound to the expected attempt and host"
            )
        now = datetime.now(UTC)
        observed_at = evidence.observed_at.astimezone(UTC)
        age_seconds = (now - observed_at).total_seconds()
        if age_seconds < 0 or age_seconds > observation.evidence_max_age_seconds:
            raise BrokerRecoveryCoordinatorError(
                "recovery evidence is outside the configured freshness window"
            )

        current_state = self._job_state_lookup(tenant_id, job_id)
        if current_state != BrokerJobState.INDETERMINATE:
            raise BrokerRecoveryCoordinatorError(
                "durable broker job state is not indeterminate"
            )

        lease = self._leases.acquire(
            tenant_id=tenant_id,
            job_id=job_id,
            owner_id=owner_id,
            lease_seconds=lease_seconds,
        )
        disposition = classify_recovery_observation(observation)
        if lease is None:
            return RecoveryCoordinationResult(
                status=RecoveryCoordinationStatus.LEASE_HELD,
                disposition=disposition,
            )

        evidence_record = self._evidence.append(
            tenant_id=tenant_id,
            job_id=job_id,
            evidence=evidence,
        )
        verification = self._evidence.verify(
            tenant_id=tenant_id,
            job_id=job_id,
        )
        reason = self._reason(
            observation=observation,
            evidence=evidence,
            verification=verification,
        )
        quarantine = self._quarantines.quarantine(
            host_ref=observation.expected_host_ref,
            tenant_id=tenant_id,
            job_id=job_id,
            launch_attempt_id=observation.launch_attempt_id,
            reason_code=reason,
            evidence_hash=(
                verification.terminal_hash if verification.valid else None
            ),
        )
        return RecoveryCoordinationResult(
            status=RecoveryCoordinationStatus.QUARANTINED,
            disposition=disposition,
            lease=lease,
            evidence_record=evidence_record,
            evidence_verification=verification,
            quarantine=quarantine,
        )
