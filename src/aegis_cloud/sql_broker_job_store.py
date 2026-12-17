"""PostgreSQL-capable durable broker job store; performs no host execution."""
from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from aegis_cloud.broker_job_event_model import BrokerJobEvent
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

    def get_by_idempotency_key(
        self, *, tenant_id: UUID, idempotency_key: UUID
    ) -> BrokerJobRecord | None:
        """Read the current job after uncertain IPC delivery.

        Callers must authenticate their tenant context and compare the returned
        fingerprint with the original canonical request before treating it as
        the same submission. This lookup does not consume an authorization nonce.
        """
        row = self._session.scalar(
            select(BrokerJob).where(
                BrokerJob.tenant_id == tenant_id,
                BrokerJob.idempotency_key == idempotency_key,
            )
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

    def record_dispatch_intent(
        self,
        *,
        tenant_id: UUID,
        job_id: UUID,
        expected_revision: int,
        event_key: UUID,
        launch_attempt_id: UUID,
    ) -> BrokerJobEvent:
        """Atomically persist dispatch intent and advance queued -> starting.

        The caller owns the outer transaction and must commit before any external
        side effect. Reusing an event key returns the original event only when the
        launch-attempt identity matches. This method never contacts a host.
        """
        with self._session.begin_nested():
            row = self._session.scalar(
                select(BrokerJob)
                .where(BrokerJob.tenant_id == tenant_id, BrokerJob.id == job_id)
                .with_for_update()
            )
            if row is None:
                raise BrokerJobStateError("broker job was not found for this tenant")

            existing = self._session.scalar(
                select(BrokerJobEvent).where(
                    BrokerJobEvent.tenant_id == tenant_id,
                    BrokerJobEvent.job_id == job_id,
                    BrokerJobEvent.event_key == event_key,
                )
            )
            if existing is not None:
                if existing.launch_attempt_id != launch_attempt_id:
                    raise BrokerJobStateError("dispatch event key conflicts with launch attempt")
                return existing

            if row.revision != expected_revision:
                raise BrokerJobStateError("broker job revision conflict")
            if BrokerJobState(row.state) != BrokerJobState.QUEUED:
                raise BrokerJobStateError("dispatch intent requires a queued broker job")

            sequence = self._session.scalar(
                select(func.coalesce(func.max(BrokerJobEvent.sequence), 0)).where(
                    BrokerJobEvent.tenant_id == tenant_id,
                    BrokerJobEvent.job_id == job_id,
                )
            ) + 1
            event = BrokerJobEvent(
                tenant_id=tenant_id,
                job_id=job_id,
                sequence=sequence,
                event_key=event_key,
                event_type="dispatch_intent_recorded",
                job_revision=expected_revision + 1,
                launch_attempt_id=launch_attempt_id,
                created_at=datetime.now(UTC),
            )
            self._session.add(event)
            result = self._session.execute(
                update(BrokerJob)
                .where(
                    BrokerJob.tenant_id == tenant_id,
                    BrokerJob.id == job_id,
                    BrokerJob.revision == expected_revision,
                    BrokerJob.state == BrokerJobState.QUEUED.value,
                )
                .values(
                    state=BrokerJobState.STARTING.value,
                    revision=expected_revision + 1,
                    updated_at=datetime.now(UTC),
                )
            )
            if result.rowcount != 1:
                raise BrokerJobStateError("broker job revision conflict")
            self._session.flush()
            return event
