"""PostgreSQL persistence for evidence-bound broker quarantine decisions.

This store records recommendations and release receipts only. It never isolates,
unisolates, signals, adopts, dispatches, or deletes host resources.
"""
import re
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from aegis_cloud.broker_job_persistence_model import BrokerJob
from aegis_cloud.broker_job_state import BrokerJobState
from aegis_cloud.broker_quarantine_model import (
    BrokerQuarantineCase,
    BrokerQuarantineReleaseAuthorization,
)
from aegis_cloud.broker_recovery_evidence_model import BrokerRecoveryEvidence
from aegis_cloud.broker_recovery_lease_model import BrokerRecoveryLease
from aegis_cloud.sql_broker_recovery_evidence_store import SqlBrokerRecoveryEvidenceStore

_HASH = re.compile(r"^[0-9a-f]{64}$")
_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,159}$")
_REASON = re.compile(r"^[a-z][a-z0-9_]{0,79}$")


class BrokerQuarantineError(ValueError):
    """Raised when quarantine persistence or release authorization is unsafe."""


class BrokerQuarantineReceipt(BaseModel):
    """Immutable receipt for a durable quarantine case."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: UUID
    tenant_id: UUID
    job_id: UUID
    launch_attempt_id: UUID
    host_ref: str
    evidence_record_id: UUID
    evidence_hash: str
    reason_code: str
    idempotency_key: UUID
    status: str
    release_authorization_id: UUID | None
    created_at: datetime
    released_at: datetime | None


class BrokerQuarantineAuthorizationReceipt(BaseModel):
    """Immutable receipt for a single-use operator approval."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    authorization_id: UUID
    case_id: UUID
    approver_id: UUID
    evidence_hash: str
    proof_hash: str
    authorized_at: datetime
    expires_at: datetime
    consumed_at: datetime | None


def _case_receipt(row: BrokerQuarantineCase) -> BrokerQuarantineReceipt:
    return BrokerQuarantineReceipt(
        id=row.id,
        tenant_id=row.tenant_id,
        job_id=row.job_id,
        launch_attempt_id=row.launch_attempt_id,
        host_ref=row.host_ref,
        evidence_record_id=row.evidence_record_id,
        evidence_hash=row.evidence_hash,
        reason_code=row.reason_code,
        idempotency_key=row.idempotency_key,
        status=row.status,
        release_authorization_id=row.release_authorization_id,
        created_at=row.created_at,
        released_at=row.released_at,
    )


def _authorization_receipt(
    row: BrokerQuarantineReleaseAuthorization,
) -> BrokerQuarantineAuthorizationReceipt:
    return BrokerQuarantineAuthorizationReceipt(
        authorization_id=row.authorization_id,
        case_id=row.case_id,
        approver_id=row.approver_id,
        evidence_hash=row.evidence_hash,
        proof_hash=row.proof_hash,
        authorized_at=row.authorized_at,
        expires_at=row.expires_at,
        consumed_at=row.consumed_at,
    )


class SqlBrokerQuarantineStore:
    """PostgreSQL-only quarantine ledger; caller owns and commits transactions."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def _require_postgres(self) -> None:
        if self._session.bind is None or self._session.bind.dialect.name != "postgresql":
            raise BrokerQuarantineError("broker quarantine persistence requires PostgreSQL")

    def recommend(
        self,
        *,
        tenant_id: UUID,
        job_id: UUID,
        launch_attempt_id: UUID,
        host_ref: str,
        evidence_record_id: UUID,
        evidence_hash: str,
        reason_code: str,
        idempotency_key: UUID,
    ) -> BrokerQuarantineReceipt:
        """Persist an idempotent quarantine recommendation against exact evidence.

        Only indeterminate jobs and a matching resource-inventory evidence record
        that explicitly reports incomplete or ambiguous ownership are eligible.
        """
        self._require_postgres()
        if not _REF.fullmatch(host_ref):
            raise BrokerQuarantineError("host reference is invalid")
        if not _HASH.fullmatch(evidence_hash):
            raise BrokerQuarantineError("evidence hash must be lowercase SHA-256")
        if not _REASON.fullmatch(reason_code):
            raise BrokerQuarantineError("quarantine reason code is invalid")

        job = self._session.scalar(
            select(BrokerJob)
            .where(BrokerJob.tenant_id == tenant_id, BrokerJob.id == job_id)
            .with_for_update()
        )
        if job is None:
            raise BrokerQuarantineError("broker job was not found for this tenant")
        if job.state != BrokerJobState.INDETERMINATE.value:
            raise BrokerQuarantineError("quarantine recommendation requires an indeterminate job")

        verification = SqlBrokerRecoveryEvidenceStore(self._session).verify(
            tenant_id=tenant_id, job_id=job_id
        )
        if not verification.valid:
            raise BrokerQuarantineError("recovery evidence hash chain is invalid")
        latest_evidence = self._session.scalar(
            select(BrokerRecoveryEvidence)
            .where(
                BrokerRecoveryEvidence.tenant_id == tenant_id,
                BrokerRecoveryEvidence.job_id == job_id,
            )
            .order_by(BrokerRecoveryEvidence.sequence.desc())
            .limit(1)
        )
        if latest_evidence is None or latest_evidence.id != evidence_record_id:
            raise BrokerQuarantineError("quarantine recommendation requires latest job evidence")

        evidence = self._session.scalar(
            select(BrokerRecoveryEvidence).where(
                BrokerRecoveryEvidence.id == evidence_record_id,
                BrokerRecoveryEvidence.tenant_id == tenant_id,
                BrokerRecoveryEvidence.job_id == job_id,
            )
        )
        if evidence is None:
            raise BrokerQuarantineError("bound recovery evidence was not found")
        if (
            evidence.record_hash != evidence_hash
            or evidence.evidence_type != "resource_inventory"
            or evidence.launch_attempt_id != launch_attempt_id
        ):
            raise BrokerQuarantineError("recovery evidence identity or hash does not match")
        data = evidence.evidence_data
        if data.get("host_ref") != host_ref:
            raise BrokerQuarantineError("inventory host identity does not match")
        if not (
            data.get("inventory_complete") is False
            or data.get("ownership_ambiguous") is True
            or data.get("all_resources_match_job") is False
        ):
            raise BrokerQuarantineError(
                "inventory does not contain a quarantine-relevant uncertainty"
            )

        existing = self._session.scalar(
            select(BrokerQuarantineCase).where(
                BrokerQuarantineCase.tenant_id == tenant_id,
                BrokerQuarantineCase.idempotency_key == idempotency_key,
            )
        )
        if existing is not None:
            expected = (
                existing.job_id == job_id
                and existing.launch_attempt_id == launch_attempt_id
                and existing.host_ref == host_ref
                and existing.evidence_record_id == evidence_record_id
                and existing.evidence_hash == evidence_hash
                and existing.reason_code == reason_code
            )
            if not expected:
                raise BrokerQuarantineError("quarantine idempotency key conflicts with request")
            return _case_receipt(existing)

        existing_attempt = self._session.scalar(
            select(BrokerQuarantineCase).where(
                BrokerQuarantineCase.tenant_id == tenant_id,
                BrokerQuarantineCase.job_id == job_id,
                BrokerQuarantineCase.launch_attempt_id == launch_attempt_id,
            )
        )
        if existing_attempt is not None:
            raise BrokerQuarantineError(
                "a quarantine case already exists for this launch attempt"
            )

        row = BrokerQuarantineCase(
            id=uuid4(),
            tenant_id=tenant_id,
            job_id=job_id,
            launch_attempt_id=launch_attempt_id,
            host_ref=host_ref,
            evidence_record_id=evidence_record_id,
            evidence_hash=evidence_hash,
            reason_code=reason_code,
            idempotency_key=idempotency_key,
            status="active",
        )
        self._session.add(row)
        self._session.flush()
        return _case_receipt(row)

    def authorize_release(
        self,
        *,
        tenant_id: UUID,
        case_id: UUID,
        authorization_id: UUID,
        approver_id: UUID,
        authorization_evidence_ref: str,
        evidence_hash: str,
        proof_hash: str,
        expires_at: datetime,
    ) -> BrokerQuarantineAuthorizationReceipt:
        """Record a short-lived approval whose proof was verified by the caller.

        Authentication, role authorization and cryptographic proof verification
        must happen before this method is called. This method stores a hash of
        that proof, not the proof itself.
        """
        self._require_postgres()
        if not _REF.fullmatch(authorization_evidence_ref):
            raise BrokerQuarantineError("authorization evidence reference is invalid")
        if not _HASH.fullmatch(evidence_hash) or not _HASH.fullmatch(proof_hash):
            raise BrokerQuarantineError("authorization hashes must be lowercase SHA-256")
        if expires_at.tzinfo is None or expires_at.utcoffset() is None:
            raise BrokerQuarantineError("authorization expiry must be timezone-aware")

        case = self._session.scalar(
            select(BrokerQuarantineCase)
            .where(
                BrokerQuarantineCase.tenant_id == tenant_id,
                BrokerQuarantineCase.id == case_id,
            )
            .with_for_update()
        )
        if case is None or case.status != "active":
            raise BrokerQuarantineError("active quarantine case was not found")
        if case.evidence_hash != evidence_hash:
            raise BrokerQuarantineError("authorization is not bound to current quarantine evidence")

        now = self._session.scalar(select(func.now()))
        expiry = expires_at.astimezone(UTC)
        if expiry <= now or expiry > now + timedelta(minutes=15):
            raise BrokerQuarantineError("authorization expiry must be within the next 15 minutes")

        existing = self._session.scalar(
            select(BrokerQuarantineReleaseAuthorization).where(
                BrokerQuarantineReleaseAuthorization.authorization_id == authorization_id
            )
        )
        if existing is not None:
            if (
                existing.tenant_id != tenant_id
                or existing.case_id != case_id
                or existing.approver_id != approver_id
                or existing.evidence_hash != evidence_hash
                or existing.proof_hash != proof_hash
                or existing.authorization_evidence_ref != authorization_evidence_ref
            ):
                raise BrokerQuarantineError("authorization ID conflicts with another approval")
            return _authorization_receipt(existing)

        row = BrokerQuarantineReleaseAuthorization(
            id=uuid4(),
            tenant_id=tenant_id,
            case_id=case_id,
            authorization_id=authorization_id,
            approver_id=approver_id,
            authorization_evidence_ref=authorization_evidence_ref,
            evidence_hash=evidence_hash,
            proof_hash=proof_hash,
            authorized_at=now,
            expires_at=expiry,
        )
        self._session.add(row)
        self._session.flush()
        return _authorization_receipt(row)

    def release_record(
        self,
        *,
        tenant_id: UUID,
        case_id: UUID,
        authorization_id: UUID,
        owner_id: UUID,
        fencing_token: int,
    ) -> BrokerQuarantineReceipt:
        """Record release only with fresh evidence, an unexpired approval and lease fence.

        This changes only the database case state. It does not unisolate a host
        or execute any cleanup operation.
        """
        self._require_postgres()
        if (
            isinstance(fencing_token, bool)
            or not isinstance(fencing_token, int)
            or fencing_token <= 0
        ):
            raise BrokerQuarantineError("recovery fencing token must be a positive integer")
        case = self._session.scalar(
            select(BrokerQuarantineCase)
            .where(
                BrokerQuarantineCase.tenant_id == tenant_id,
                BrokerQuarantineCase.id == case_id,
            )
            .with_for_update()
        )
        if case is None:
            raise BrokerQuarantineError("quarantine case was not found")
        if case.status != "active":
            raise BrokerQuarantineError("quarantine case is not active")

        job = self._session.scalar(
            select(BrokerJob)
            .where(BrokerJob.tenant_id == tenant_id, BrokerJob.id == case.job_id)
            .with_for_update()
        )
        if job is None:
            raise BrokerQuarantineError("quarantined broker job no longer exists")

        lease = self._session.scalar(
            select(BrokerRecoveryLease)
            .where(
                BrokerRecoveryLease.tenant_id == tenant_id,
                BrokerRecoveryLease.job_id == case.job_id,
                BrokerRecoveryLease.owner_id == owner_id,
                BrokerRecoveryLease.fencing_token == fencing_token,
                BrokerRecoveryLease.expires_at > func.now(),
            )
            .with_for_update()
        )
        if lease is None:
            raise BrokerQuarantineError("a current recovery lease fence is required")

        verification = SqlBrokerRecoveryEvidenceStore(self._session).verify(
            tenant_id=tenant_id, job_id=case.job_id
        )
        if not verification.valid:
            raise BrokerQuarantineError("recovery evidence hash chain is invalid")
        evidence = self._session.scalar(
            select(BrokerRecoveryEvidence).where(
                BrokerRecoveryEvidence.id == case.evidence_record_id,
                BrokerRecoveryEvidence.tenant_id == tenant_id,
                BrokerRecoveryEvidence.job_id == case.job_id,
            )
        )
        latest = self._session.scalar(
            select(BrokerRecoveryEvidence)
            .where(
                BrokerRecoveryEvidence.tenant_id == tenant_id,
                BrokerRecoveryEvidence.job_id == case.job_id,
            )
            .order_by(BrokerRecoveryEvidence.sequence.desc())
            .limit(1)
        )
        if (
            evidence is None
            or evidence.record_hash != case.evidence_hash
            or latest is None
            or latest.id != evidence.id
            or latest.record_hash != case.evidence_hash
        ):
            raise BrokerQuarantineError(
                "quarantine evidence is no longer the latest verified job evidence"
            )

        approval = self._session.scalar(
            select(BrokerQuarantineReleaseAuthorization)
            .where(
                BrokerQuarantineReleaseAuthorization.tenant_id == tenant_id,
                BrokerQuarantineReleaseAuthorization.case_id == case_id,
                BrokerQuarantineReleaseAuthorization.authorization_id == authorization_id,
            )
            .with_for_update()
        )
        if (
            approval is None
            or approval.consumed_at is not None
            or approval.evidence_hash != case.evidence_hash
            or approval.expires_at <= self._session.scalar(select(func.now()))
        ):
            raise BrokerQuarantineError("release authorization is missing, expired or already used")

        now = self._session.scalar(select(func.now()))
        approval.consumed_at = now
        case.status = "released"
        case.release_authorization_id = authorization_id
        case.released_at = now
        self._session.flush()
        return _case_receipt(case)
