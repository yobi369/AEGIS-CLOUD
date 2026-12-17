"""Tests for broker job-state and idempotency contracts."""
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from aegis_cloud.broker_job_state import (
    BrokerIdempotencyConflict,
    BrokerJobState,
    BrokerJobStateError,
    InMemoryBrokerJobStore,
    ReservationDisposition,
    validate_state_transition,
)
from aegis_cloud.host_broker_protocol import BrokerAuthorizationEnvelope, BrokerJobRequest
from aegis_cloud.sandbox_runtime import SandboxJobSpec


def make_request(*, idempotency_key=None, action="agent.revoke"):
    now = datetime(2026, 11, 25, 17, 0, tzinfo=UTC)
    tenant_id, request_id, target_ref = uuid4(), uuid4(), uuid4()
    job = SandboxJobSpec(
        tenant_id=tenant_id, request_id=request_id, action=action,
        target_ref=target_ref, policy_version="policy-v1",
        image_digest="sha256:" + "a" * 64, timeout_seconds=60,
        cpu_millis=500, memory_mb=256, disk_mb=128,
    )
    envelope = BrokerAuthorizationEnvelope(
        protocol_version="v1", audience="aegis-host-broker", key_id="test-key",
        tenant_id=tenant_id, request_id=request_id, proposal_id=uuid4(),
        action=action, target_ref=target_ref, policy_version="policy-v1",
        nonce=uuid4(), issued_at=now - timedelta(seconds=5),
        expires_at=now + timedelta(minutes=2), signature="A" * 43,
    )
    return BrokerJobRequest(
        envelope=envelope, job=job, idempotency_key=idempotency_key or uuid4()
    )


def test_identical_retry_returns_same_job_and_current_state():
    store = InMemoryBrokerJobStore()
    request = make_request()
    first = store.reserve(request)
    store.transition(
        tenant_id=first.tenant_id, job_id=first.job_id,
        expected_revision=0, new_state=BrokerJobState.QUEUED,
    )
    retry = store.reserve(request)
    assert retry.disposition == ReservationDisposition.REPLAYED
    assert retry.job_id == first.job_id
    assert retry.state == BrokerJobState.QUEUED
    assert retry.revision == 1


def test_uncertain_delivery_can_be_reconciled_by_tenant_scoped_idempotency_key():
    store = InMemoryBrokerJobStore()
    request = make_request()
    accepted = store.reserve(request)
    current = store.get_by_idempotency_key(
        tenant_id=request.envelope.tenant_id,
        idempotency_key=request.idempotency_key,
    )
    assert current is not None
    assert current.job_id == accepted.job_id
    assert current.request_fingerprint == accepted.request_fingerprint
    assert store.get_by_idempotency_key(
        tenant_id=uuid4(), idempotency_key=request.idempotency_key
    ) is None


def test_same_key_with_different_request_fingerprint_is_rejected():
    store = InMemoryBrokerJobStore()
    key = uuid4()
    first = store.reserve(make_request(idempotency_key=key))
    different = make_request(idempotency_key=key)
    # Keep the tenant and key the same while changing signed request content.
    changed_envelope = different.envelope.model_copy(
        update={"tenant_id": first.tenant_id, "request_id": first.request_id}
    )
    changed_job = different.job.model_copy(
        update={"tenant_id": first.tenant_id, "request_id": first.request_id}
    )
    conflicting = BrokerJobRequest(
        envelope=changed_envelope, job=changed_job, idempotency_key=key
    )
    with pytest.raises(BrokerIdempotencyConflict):
        store.reserve(conflicting)


def test_tenant_scoping_prevents_cross_tenant_key_collision():
    store = InMemoryBrokerJobStore()
    key = uuid4()
    first = store.reserve(make_request(idempotency_key=key))
    second = store.reserve(make_request(idempotency_key=key))
    assert first.tenant_id != second.tenant_id
    assert first.job_id != second.job_id


def test_state_transitions_are_monotonic_and_terminal_states_are_immutable():
    validate_state_transition(BrokerJobState.ACCEPTED, BrokerJobState.QUEUED)
    validate_state_transition(BrokerJobState.RUNNING, BrokerJobState.SUCCEEDED)
    with pytest.raises(BrokerJobStateError):
        validate_state_transition(BrokerJobState.RUNNING, BrokerJobState.QUEUED)
    with pytest.raises(BrokerJobStateError):
        validate_state_transition(BrokerJobState.SUCCEEDED, BrokerJobState.RUNNING)


def test_indeterminate_state_is_frozen_until_evidence_backed_reconciliation_exists():
    for next_state in BrokerJobState:
        with pytest.raises(BrokerJobStateError):
            validate_state_transition(BrokerJobState.INDETERMINATE, next_state)


def test_compare_and_set_rejects_stale_revision_and_unknown_tenant():
    store = InMemoryBrokerJobStore()
    reservation = store.reserve(make_request())
    store.transition(
        tenant_id=reservation.tenant_id, job_id=reservation.job_id,
        expected_revision=0, new_state=BrokerJobState.QUEUED,
    )
    with pytest.raises(BrokerJobStateError, match="revision conflict"):
        store.transition(
            tenant_id=reservation.tenant_id, job_id=reservation.job_id,
            expected_revision=0, new_state=BrokerJobState.STARTING,
        )
    assert store.get(tenant_id=uuid4(), job_id=reservation.job_id) is None


def test_concurrent_identical_reservations_create_exactly_one_job():
    store = InMemoryBrokerJobStore()
    request = make_request()
    with ThreadPoolExecutor(max_workers=12) as pool:
        reservations = list(pool.map(lambda _: store.reserve(request), range(48)))
    assert len({item.job_id for item in reservations}) == 1
    assert sum(item.disposition == ReservationDisposition.CREATED for item in reservations) == 1
    assert sum(item.disposition == ReservationDisposition.REPLAYED for item in reservations) == 47


def test_concurrent_compare_and_set_allows_only_one_transition():
    store = InMemoryBrokerJobStore()
    reservation = store.reserve(make_request())

    def advance():
        try:
            return store.transition(
                tenant_id=reservation.tenant_id, job_id=reservation.job_id,
                expected_revision=0, new_state=BrokerJobState.QUEUED,
            )
        except BrokerJobStateError:
            return None

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: advance(), range(16)))
    assert sum(result is not None for result in results) == 1


def test_indeterminate_job_cannot_be_restarted_or_marked_terminated_by_generic_store():
    store = InMemoryBrokerJobStore()
    reservation = store.reserve(make_request())
    unknown = store.transition(
        tenant_id=reservation.tenant_id, job_id=reservation.job_id,
        expected_revision=0, new_state=BrokerJobState.INDETERMINATE,
    )
    for next_state in (BrokerJobState.QUEUED, BrokerJobState.RUNNING, BrokerJobState.TERMINATED):
        with pytest.raises(BrokerJobStateError, match="invalid broker job transition"):
            store.transition(
                tenant_id=reservation.tenant_id, job_id=reservation.job_id,
                expected_revision=unknown.revision, new_state=next_state,
            )
    current = store.get(tenant_id=reservation.tenant_id, job_id=reservation.job_id)
    assert current.state == BrokerJobState.INDETERMINATE
