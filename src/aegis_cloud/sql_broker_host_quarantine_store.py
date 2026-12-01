"""Fail-closed PostgreSQL host quarantine persistence and clearance gate."""

import re
from datetime import datetime
from enum import StrEnum
from typing import Protocol
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import case, func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from aegis_cloud.broker_host_quarantine_model import BrokerHostQuarantine
from aegis_cloud.broker_job_persistence_model import BrokerJob
from aegis_cloud.broker_job_state import BrokerJobState
from aegis_cloud.broker_recovery_classification import (
    RecoveryDisposition,
    RecoveryObservation,
    classify_recovery_observation,
)
from aegis_cloud.sql_broker_recovery_evidence_store import (
    RecoveryEvidenceVerification,
)


class BrokerHostQuarantineError(ValueError):
    """Raised when host quarantine or its clearance proof is invalid."""


class HostQuarantineReason(StrEnum):
    INVENTORY_INCOMPLETE = "inventory_incomplete"
    OWNERSHIP_AMBIGUOUS = "ownership_ambiguous"
    ACTIVE_RESOURCES_OBSERVED = "active_resources_observed"
    OBSERVER_UNTRUSTED = "observer_untrusted"
    EVIDENCE_INTEGRITY_FAILURE = "evidence_integrity_failure"
    TEARDOWN_UNVERIFIED = "teardown_unverified"
    OPERATOR_REVIEW_REQUIRED = "operator_review_required"


class HostQuarantineRecord(BaseModel):
    """Immutable current host-wide quarantine state."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    host_ref: str = Field(min_length=1, max_length=160)
    tenant_id: UUID
    job_id: UUID
    launch_attempt_id: UUID
    reason_code: HostQuarantineReason
    evidence_hash: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    status: str
    quarantined_at: datetime
    last_observed_at: datetime
    cleared_at: datetime | None = None
    cleared_by: UUID | None = None
    clearance_ref: str | None = None
    clearance_evidence_hash: str | None = Field(
        default=None, pattern=r"^[a-f0-9]{64}$"
    )


class HostQuarantineClearanceVerifier(Protocol):
    """Independent operator/host-wide verifier required to clear a quarantine."""

    def verify_clearance(
        self,
        *,
        record: HostQuarantineRecord,
        operator_id: UUID,
        clearance_ref: str,
        evidence_verification: RecoveryEvidenceVerification,
        observation: RecoveryObservation,
    ) -> bool:
        """Verify operator authority and that no unresolved job still needs quarantine."""


_CLEARANCE_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,159}$")


class SqlBrokerHostQuarantineStore:
    """PostgreSQL-only host quarantine store; caller owns commit/rollback."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def _require_postgres(self) -> None:
        if self._session.bind is None or self._session.bind.dialect.name != "postgresql":
            raise BrokerHostQuarantineError("host quarantine requires PostgreSQL")

    @staticmethod
    def _record(row: BrokerHostQuarantine) -> HostQuarantineRecord:
        return HostQuarantineRecord(
            host_ref=row.host_ref,
            tenant_id=row.tenant_id,
            job_id=row.job_id,
            launch_attempt_id=row.launch_attempt_id,
            reason_code=HostQuarantineReason(row.reason_code),
            evidence_hash=row.evidence_hash,
            status=row.status,
            quarantined_at=row.quarantined_at,
            last_observed_at=row.last_observed_at,
            cleared_at=row.cleared_at,
            cleared_by=row.cleared_by,
            clearance_ref=row.clearance_ref,
            clearance_evidence_hash=row.clearance_evidence_hash,
        )

    def quarantine(
        self,
        *,
        host_ref: str,
        tenant_id: UUID,
        job_id: UUID,
        launch_attempt_id: UUID,
        reason_code: HostQuarantineReason,
        evidence_hash: str | None,
    ) -> HostQuarantineRecord:
        """Quarantine a host for an indeterminate job; never auto-clear it."""
        self._require_postgres()
        if (
            not isinstance(host_ref, str)
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,159}", host_ref) is None
        ):
            raise BrokerHostQuarantineError("host reference is invalid")
        if evidence_hash is not None and re.fullmatch(r"[a-f0-9]{64}", evidence_hash) is None:
            raise BrokerHostQuarantineError("quarantine evidence hash is invalid")
        try:
            reason = HostQuarantineReason(reason_code)
        except ValueError as exc:
            raise BrokerHostQuarantineError("quarantine reason is invalid") from exc

        job = self._session.scalar(
            select(BrokerJob)
            .where(BrokerJob.tenant_id == tenant_id, BrokerJob.id == job_id)
            .with_for_update()
        )
        if job is None:
            raise BrokerHostQuarantineError("broker job was not found for this tenant")
        if job.state != BrokerJobState.INDETERMINATE.value:
            raise BrokerHostQuarantineError(
                "host quarantine requires an indeterminate broker job"
            )

        table = BrokerHostQuarantine.__table__
        was_cleared = table.c.status == "cleared"
        statement = insert(BrokerHostQuarantine).values(
            host_ref=host_ref,
            tenant_id=tenant_id,
            job_id=job_id,
            launch_attempt_id=launch_attempt_id,
            reason_code=reason.value,
            evidence_hash=evidence_hash,
            status="quarantined",
            quarantined_at=func.now(),
            last_observed_at=func.now(),
        )
        statement = statement.on_conflict_do_update(
            index_elements=[table.c.host_ref],
            set_={
                "tenant_id": case(
                    (was_cleared, statement.excluded.tenant_id),
                    else_=table.c.tenant_id,
                ),
                "job_id": case(
                    (was_cleared, statement.excluded.job_id),
                    else_=table.c.job_id,
                ),
                "launch_attempt_id": case(
                    (was_cleared, statement.excluded.launch_attempt_id),
                    else_=table.c.launch_attempt_id,
                ),
                "reason_code": case(
                    (was_cleared, statement.excluded.reason_code),
                    else_=table.c.reason_code,
                ),
                "evidence_hash": case(
                    (was_cleared, statement.excluded.evidence_hash),
                    else_=table.c.evidence_hash,
                ),
                "status": "quarantined",
                "quarantined_at": case(
                    (was_cleared, func.now()), else_=table.c.quarantined_at
                ),
                "last_observed_at": func.now(),
                "cleared_at": None,
                "cleared_by": None,
                "clearance_ref": None,
                "clearance_evidence_hash": None,
            },
        ).returning(BrokerHostQuarantine)
        row = self._session.execute(statement).scalar_one()
        return self._record(row)

    def get(self, *, host_ref: str) -> HostQuarantineRecord | None:
        self._require_postgres()
        row = self._session.get(BrokerHostQuarantine, host_ref)
        return self._record(row) if row is not None else None

    def is_quarantined(self, *, host_ref: str) -> bool:
        self._require_postgres()
        status = self._session.scalar(
            select(BrokerHostQuarantine.status).where(
                BrokerHostQuarantine.host_ref == host_ref
            )
        )
        return status == "quarantined"

    def clear(
        self,
        *,
        host_ref: str,
        operator_id: UUID,
        clearance_ref: str,
        evidence_verification: RecoveryEvidenceVerification,
        observation: RecoveryObservation,
        verifier: HostQuarantineClearanceVerifier | None,
    ) -> HostQuarantineRecord:
        """Clear only with terminal proof, resource absence, and an external verifier."""
        self._require_postgres()
        if verifier is None:
            raise BrokerHostQuarantineError(
                "independent host quarantine clearance verifier is required"
            )
        if _CLEARANCE_REF.fullmatch(clearance_ref) is None:
            raise BrokerHostQuarantineError("clearance reference is invalid")

        row = self._session.scalar(
            select(BrokerHostQuarantine)
            .where(BrokerHostQuarantine.host_ref == host_ref)
            .with_for_update()
        )
        if row is None or row.status != "quarantined":
            raise BrokerHostQuarantineError("host is not currently quarantined")

        if (
            not evidence_verification.valid
            or evidence_verification.tenant_id != row.tenant_id
            or evidence_verification.job_id != row.job_id
            or re.fullmatch(r"[a-f0-9]{64}", evidence_verification.terminal_hash) is None
        ):
            raise BrokerHostQuarantineError(
                "clearance requires a valid matching evidence hash chain"
            )
        if (
            observation.tenant_id != row.tenant_id
            or observation.job_id != row.job_id
            or observation.launch_attempt_id != row.launch_attempt_id
            or observation.expected_host_ref != row.host_ref
            or observation.terminal_evidence is None
            or not observation.terminal_evidence.resource_absence_confirmed
            or classify_recovery_observation(observation)
            != RecoveryDisposition.TERMINAL_EVIDENCE_VERIFIED
        ):
            raise BrokerHostQuarantineError(
                "clearance requires fresh identity-bound terminal and resource-absence evidence"
            )

        record = self._record(row)
        if not verifier.verify_clearance(
            record=record,
            operator_id=operator_id,
            clearance_ref=clearance_ref,
            evidence_verification=evidence_verification,
            observation=observation,
        ):
            raise BrokerHostQuarantineError(
                "independent verifier rejected host quarantine clearance"
            )

        updated = self._session.execute(
            update(BrokerHostQuarantine)
            .where(
                BrokerHostQuarantine.host_ref == host_ref,
                BrokerHostQuarantine.status == "quarantined",
            )
            .values(
                status="cleared",
                cleared_at=func.now(),
                cleared_by=operator_id,
                clearance_ref=clearance_ref,
                clearance_evidence_hash=evidence_verification.terminal_hash,
                last_observed_at=func.now(),
            )
            .returning(BrokerHostQuarantine)
        ).scalar_one_or_none()
        if updated is None:
            raise BrokerHostQuarantineError(
                "host quarantine changed while clearance was being applied"
            )
        return self._record(updated)
