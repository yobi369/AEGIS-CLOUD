"""Non-privileged broker job-state and idempotency contracts.

The in-memory implementation is a deterministic test fixture only. Production
implementations must provide durable, transactional uniqueness and compare-and-set
semantics across processes and host restarts.
"""
from __future__ import annotations

from enum import StrEnum
from threading import RLock
from typing import Protocol
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field

from aegis_cloud.host_broker_protocol import BrokerJobRequest, broker_request_fingerprint


class BrokerJobStateError(ValueError):
    """Raised when a broker job state or reservation operation is invalid."""


class BrokerIdempotencyConflict(BrokerJobStateError):
    """Raised when a key is reused for a different canonical request."""


class BrokerJobState(StrEnum):
    ACCEPTED = "accepted"
    QUEUED = "queued"
    STARTING = "starting"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    TERMINATING = "terminating"
    TERMINATED = "terminated"
    INDETERMINATE = "indeterminate"


class ReservationDisposition(StrEnum):
    CREATED = "created"
    REPLAYED = "replayed"


class BrokerJobReservation(BaseModel):
    """Stable identity returned for both first submission and identical retries."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tenant_id: UUID
    idempotency_key: UUID
    request_id: UUID
    job_id: UUID
    request_fingerprint: str = Field(pattern=r"^[a-f0-9]{64}$")
    state: BrokerJobState
    revision: int = Field(ge=0)
    disposition: ReservationDisposition


class BrokerJobRecord(BaseModel):
    """Immutable state snapshot; revisions support compare-and-set updates."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tenant_id: UUID
    idempotency_key: UUID
    request_id: UUID
    job_id: UUID
    request_fingerprint: str = Field(pattern=r"^[a-f0-9]{64}$")
    state: BrokerJobState
    revision: int = Field(ge=0)


_ALLOWED_TRANSITIONS: dict[BrokerJobState, frozenset[BrokerJobState]] = {
    BrokerJobState.ACCEPTED: frozenset({
        BrokerJobState.QUEUED, BrokerJobState.FAILED, BrokerJobState.INDETERMINATE,
    }),
    BrokerJobState.QUEUED: frozenset({
        BrokerJobState.STARTING, BrokerJobState.FAILED, BrokerJobState.INDETERMINATE,
    }),
    BrokerJobState.STARTING: frozenset({
        BrokerJobState.RUNNING, BrokerJobState.FAILED, BrokerJobState.TIMED_OUT,
        BrokerJobState.TERMINATING, BrokerJobState.INDETERMINATE,
    }),
    BrokerJobState.RUNNING: frozenset({
        BrokerJobState.SUCCEEDED, BrokerJobState.FAILED, BrokerJobState.TIMED_OUT,
        BrokerJobState.TERMINATING, BrokerJobState.INDETERMINATE,
    }),
    BrokerJobState.TERMINATING: frozenset({
        BrokerJobState.TERMINATED, BrokerJobState.INDETERMINATE,
    }),
    # Fail closed after uncertainty. A future dedicated reconciliation API must
    # persist and validate independent host evidence before this state can advance.
    BrokerJobState.INDETERMINATE: frozenset(),
    BrokerJobState.SUCCEEDED: frozenset(),
    BrokerJobState.FAILED: frozenset(),
    BrokerJobState.TIMED_OUT: frozenset(),
    BrokerJobState.TERMINATED: frozenset(),
}


def validate_state_transition(
    current: BrokerJobState, requested: BrokerJobState
) -> None:
    """Enforce the explicit lifecycle graph; terminal states are immutable."""
    if requested not in _ALLOWED_TRANSITIONS[current]:
        raise BrokerJobStateError(
            f"invalid broker job transition: {current.value} -> {requested.value}"
        )


class BrokerJobStore(Protocol):
    """Persistence contract; methods must be atomic across workers and restarts."""

    def reserve(
        self, request: BrokerJobRequest
    ) -> BrokerJobReservation:
        """Atomically create or retrieve a job under tenant + idempotency key."""

    def get(
        self, *, tenant_id: UUID, job_id: UUID
    ) -> BrokerJobRecord | None:
        """Return a tenant-scoped immutable job snapshot."""

    def get_by_idempotency_key(
        self, *, tenant_id: UUID, idempotency_key: UUID
    ) -> BrokerJobRecord | None:
        """Return a tenant-scoped job for an uncertain submission."""

    def transition(
        self,
        *,
        tenant_id: UUID,
        job_id: UUID,
        expected_revision: int,
        new_state: BrokerJobState,
    ) -> BrokerJobRecord:
        """Atomically compare revision, validate transition, and persist revision + 1."""


class InMemoryBrokerJobStore:
    """Thread-safe test fixture; not durable and not suitable for production."""

    def __init__(self) -> None:
        self._lock = RLock()
        self._by_key: dict[tuple[UUID, UUID], BrokerJobRecord] = {}
        self._by_job: dict[tuple[UUID, UUID], BrokerJobRecord] = {}

    def reserve(self, request: BrokerJobRequest) -> BrokerJobReservation:
        tenant_id = request.envelope.tenant_id
        key = (tenant_id, request.idempotency_key)
        fingerprint = broker_request_fingerprint(request)
        with self._lock:
            existing = self._by_key.get(key)
            if existing is not None:
                if existing.request_fingerprint != fingerprint:
                    raise BrokerIdempotencyConflict(
                        "idempotency key is already bound to a different request"
                    )
                disposition = ReservationDisposition.REPLAYED
                record = existing
            else:
                record = BrokerJobRecord(
                    tenant_id=tenant_id,
                    idempotency_key=request.idempotency_key,
                    request_id=request.envelope.request_id,
                    job_id=uuid4(),
                    request_fingerprint=fingerprint,
                    state=BrokerJobState.ACCEPTED,
                    revision=0,
                )
                self._by_key[key] = record
                self._by_job[(tenant_id, record.job_id)] = record
                disposition = ReservationDisposition.CREATED
            return BrokerJobReservation(
                **record.model_dump(),
                disposition=disposition,
            )

    def get(self, *, tenant_id: UUID, job_id: UUID) -> BrokerJobRecord | None:
        with self._lock:
            return self._by_job.get((tenant_id, job_id))

    def get_by_idempotency_key(
        self, *, tenant_id: UUID, idempotency_key: UUID
    ) -> BrokerJobRecord | None:
        """Read the current job without consuming authorization again."""
        with self._lock:
            return self._by_key.get((tenant_id, idempotency_key))

    def transition(
        self,
        *,
        tenant_id: UUID,
        job_id: UUID,
        expected_revision: int,
        new_state: BrokerJobState,
    ) -> BrokerJobRecord:
        with self._lock:
            key = (tenant_id, job_id)
            current = self._by_job.get(key)
            if current is None:
                raise BrokerJobStateError("broker job was not found for this tenant")
            if current.revision != expected_revision:
                raise BrokerJobStateError("broker job revision conflict")
            validate_state_transition(current.state, new_state)
            updated = current.model_copy(
                update={"state": new_state, "revision": current.revision + 1}
            )
            self._by_job[key] = updated
            self._by_key[(tenant_id, current.idempotency_key)] = updated
            return updated
