"""PostgreSQL-capable durable broker job store; performs no host execution."""
from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from aegis_cloud.broker_job_persistence_model import BrokerJob
from aegis_cloud.broker_job_state import (
    BrokerIdempotencyConflict,
    BrokerJobRecord,
    BrokerJobReservation,
    BrokerJobState,
    BrokerJobStateError,
    ReservationDisposition,
    validate_state_transition,
)
from aegis_cloud.host_broker_protocol import BrokerJobRequest, broker_request_fingerprint


class SqlBrokerJobStore:
    """Transactional SQL store; database uniqueness and CAS coordinate workers."""

    def __init__(self, session: Session) -> None:
        self._session = session

    @staticmethod
    def _record(row: BrokerJob) -> BrokerJobRecord:
        return BrokerJobRecord(
            tenant_id=row.tenant_id,
            idempotency_key=row.idempotency_key,
            request_id=row.request_id,
            job_id=row.id,
            request_fingerprint=row.request_fingerprint,
            state=BrokerJobState(row.state),
            revision=row.revision,
        )

    def reserve(self, request: BrokerJobRequest) -> BrokerJobReservation:
        tenant_id = request.envelope.tenant_id
        fingerprint = broker_request_fingerprint(request)
        candidate = BrokerJob(
            id=uuid4(),
            tenant_id=tenant_id,
            idempotency_key=request.idempotency_key,
            request_id=request.envelope.request_id,
            request_fingerprint=fingerprint,
            state=BrokerJobState.ACCEPTED.value,
            revision=0,
        )
        created = False
        try:
            # Savepoint keeps a uniqueness race from invalidating the caller's transaction.
            with self._session.begin_nested():
                self._session.add(candidate)
                self._session.flush()
            created = True
            row = candidate
        except IntegrityError:
            row = self._session.scalar(
                select(BrokerJob).where(
                    BrokerJob.tenant_id == tenant_id,
                    BrokerJob.idempotency_key == request.idempotency_key,
                )
            )
            if row is None:
                raise
            if row.request_fingerprint != fingerprint:
                raise BrokerIdempotencyConflict(
                    "idempotency key is already bound to a different request"
                ) from None
        record = self._record(row)
        return BrokerJobReservation(
            **record.model_dump(),
            disposition=(
                ReservationDisposition.CREATED if created else ReservationDisposition.REPLAYED
            ),
        )

    def get(self, *, tenant_id: UUID, job_id: UUID) -> BrokerJobRecord | None:
        row = self._session.scalar(
            select(BrokerJob).where(BrokerJob.tenant_id == tenant_id, BrokerJob.id == job_id)
        )
        return self._record(row) if row is not None else None

    def transition(
        self,
        *,
        tenant_id: UUID,
        job_id: UUID,
        expected_revision: int,
        new_state: BrokerJobState,
    ) -> BrokerJobRecord:
        row = self._session.scalar(
            select(BrokerJob).where(BrokerJob.tenant_id == tenant_id, BrokerJob.id == job_id)
        )
        if row is None:
            raise BrokerJobStateError("broker job was not found for this tenant")
        if row.revision != expected_revision:
            raise BrokerJobStateError("broker job revision conflict")
        validate_state_transition(BrokerJobState(row.state), new_state)
        result = self._session.execute(
            update(BrokerJob)
            .where(
                BrokerJob.tenant_id == tenant_id,
                BrokerJob.id == job_id,
                BrokerJob.revision == expected_revision,
                BrokerJob.state == row.state,
            )
            .values(
                state=new_state.value,
                revision=expected_revision + 1,
                updated_at=datetime.now(UTC),
            )
        )
        if result.rowcount != 1:
            raise BrokerJobStateError("broker job revision conflict")
        self._session.flush()
        updated = self._session.scalar(
            select(BrokerJob).where(BrokerJob.tenant_id == tenant_id, BrokerJob.id == job_id)
        )
        if updated is None:
            raise BrokerJobStateError("broker job disappeared during transition")
        return self._record(updated)
