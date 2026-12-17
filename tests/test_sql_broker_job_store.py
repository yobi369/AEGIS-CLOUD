"""Database-backed broker job persistence and transaction contract tests."""
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from aegis_cloud.broker_job_state import (
    BrokerIdempotencyConflict,
    BrokerJobState,
    BrokerJobStateError,
    ReservationDisposition,
)
from aegis_cloud.host_broker_protocol import BrokerAuthorizationEnvelope, BrokerJobRequest
from aegis_cloud.models import Organization
from aegis_cloud.sandbox_runtime import SandboxJobSpec
from aegis_cloud.sql_broker_job_store import SqlBrokerJobStore


def make_request(tenant_id, *, idempotency_key=None, request_id=None, policy_version="policy-v1"):
    request_id = request_id or uuid4()
    target_id = uuid4()
    now = datetime.now(UTC)
    envelope = BrokerAuthorizationEnvelope(
        protocol_version="v1",
        audience="aegis-host-broker",
        key_id="test-key",
        tenant_id=tenant_id,
        request_id=request_id,
        proposal_id=uuid4(),
        action="agent.revoke",
        target_ref=target_id,
        policy_version=policy_version,
        nonce=uuid4(),
        issued_at=now,
        expires_at=now + timedelta(minutes=2),
        signature="A" * 43,
    )
    job = SandboxJobSpec(
        tenant_id=tenant_id,
        request_id=request_id,
        action="agent.revoke",
        target_ref=target_id,
        policy_version=policy_version,
        image_digest="sha256:" + "a" * 64,
        timeout_seconds=60,
        cpu_millis=500,
        memory_mb=256,
        disk_mb=128,
        network_egress="deny",
    )
    return BrokerJobRequest(
        envelope=envelope,
        job=job,
        idempotency_key=idempotency_key or uuid4(),
    )


def make_tenant(session):
    tenant = Organization(name=f"Broker tenant {uuid4()}")
    session.add(tenant)
    session.commit()
    return tenant.id


def test_sql_store_reservation_is_stable_and_tenant_scoped(db_session):
    tenant_id = make_tenant(db_session)
    request = make_request(tenant_id)
    store = SqlBrokerJobStore(db_session)

    first = store.reserve(request)
    db_session.commit()
    retry = store.reserve(request)

    assert first.disposition == ReservationDisposition.CREATED
    assert retry.disposition == ReservationDisposition.REPLAYED
    assert retry.job_id == first.job_id
    assert retry.request_fingerprint == first.request_fingerprint
    assert store.get(tenant_id=tenant_id, job_id=first.job_id).state == BrokerJobState.ACCEPTED


def test_sql_store_reconciles_uncertain_delivery_by_tenant_scoped_key(db_session):
    tenant_id = make_tenant(db_session)
    other_tenant_id = make_tenant(db_session)
    request = make_request(tenant_id)
    store = SqlBrokerJobStore(db_session)
    reservation = store.reserve(request)
    db_session.commit()

    # Expire the identity map so the post-commit lookup must read persisted state.
    db_session.expire_all()
    recovered = SqlBrokerJobStore(db_session).get_by_idempotency_key(
        tenant_id=tenant_id,
        idempotency_key=request.idempotency_key,
    )
    assert recovered is not None
    assert recovered.job_id == reservation.job_id
    assert recovered.request_fingerprint == reservation.request_fingerprint
    assert recovered.state == BrokerJobState.ACCEPTED
    assert SqlBrokerJobStore(db_session).get_by_idempotency_key(
        tenant_id=other_tenant_id,
        idempotency_key=request.idempotency_key,
    ) is None


def test_sql_store_rejects_same_key_with_different_request(db_session):
    tenant_id = make_tenant(db_session)
    key = uuid4()
    store = SqlBrokerJobStore(db_session)
    store.reserve(make_request(tenant_id, idempotency_key=key))
    db_session.commit()

    with pytest.raises(BrokerIdempotencyConflict):
        store.reserve(make_request(tenant_id, idempotency_key=key, policy_version="policy-v2"))


def test_sql_store_compare_and_set_transition_and_terminal_immutability(db_session):
    tenant_id = make_tenant(db_session)
    store = SqlBrokerJobStore(db_session)
    reservation = store.reserve(make_request(tenant_id))
    db_session.commit()

    queued = store.transition(
        tenant_id=tenant_id,
        job_id=reservation.job_id,
        expected_revision=0,
        new_state=BrokerJobState.QUEUED,
    )
    db_session.commit()
    assert queued.revision == 1
    assert queued.state == BrokerJobState.QUEUED

    with pytest.raises(BrokerJobStateError, match="revision conflict"):
        store.transition(
            tenant_id=tenant_id,
            job_id=reservation.job_id,
            expected_revision=0,
            new_state=BrokerJobState.STARTING,
        )
    with pytest.raises(BrokerJobStateError, match="invalid broker job transition"):
        store.transition(
            tenant_id=tenant_id,
            job_id=reservation.job_id,
            expected_revision=1,
            new_state=BrokerJobState.SUCCEEDED,
        )


def test_sql_store_never_returns_another_tenants_job(db_session):
    tenant_id = make_tenant(db_session)
    other_tenant_id = make_tenant(db_session)
    store = SqlBrokerJobStore(db_session)
    reservation = store.reserve(make_request(tenant_id))
    db_session.commit()

    assert store.get(tenant_id=other_tenant_id, job_id=reservation.job_id) is None
    with pytest.raises(BrokerJobStateError, match="not found"):
        store.transition(
            tenant_id=other_tenant_id,
            job_id=reservation.job_id,
            expected_revision=0,
            new_state=BrokerJobState.QUEUED,
        )


def test_postgres_concurrent_reservations_share_one_durable_job(db_session):
    """Two workers racing on one tenant/key must converge on one committed job."""
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    from sqlalchemy.orm import sessionmaker

    engine = db_session.get_bind()
    if engine.dialect.name != "postgresql":
        pytest.skip("concurrent uniqueness semantics are verified against PostgreSQL")
    tenant_id = make_tenant(db_session)
    request = make_request(tenant_id)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    barrier = Barrier(2)

    def reserve():
        with factory() as session:
            barrier.wait(timeout=10)
            result = SqlBrokerJobStore(session).reserve(request)
            session.commit()
            return result

    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = list(pool.map(lambda _: reserve(), range(2)))

    assert first.job_id == second.job_id
    assert first.request_fingerprint == second.request_fingerprint
    assert {first.disposition, second.disposition} == {
        ReservationDisposition.CREATED,
        ReservationDisposition.REPLAYED,
    }
    with factory() as session:
        durable = SqlBrokerJobStore(session).get_by_idempotency_key(
            tenant_id=tenant_id,
            idempotency_key=request.idempotency_key,
        )
        assert durable is not None
        assert durable.job_id == first.job_id
        assert durable.state == BrokerJobState.ACCEPTED


def test_postgres_concurrent_state_transitions_allow_only_one_revision_winner(db_session):
    """Competing workers cannot both advance the same broker-job revision."""
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    from sqlalchemy.orm import sessionmaker

    engine = db_session.get_bind()
    if engine.dialect.name != "postgresql":
        pytest.skip("concurrent compare-and-set semantics are verified against PostgreSQL")
    tenant_id = make_tenant(db_session)
    reservation = SqlBrokerJobStore(db_session).reserve(make_request(tenant_id))
    db_session.commit()
    queued = SqlBrokerJobStore(db_session).transition(
        tenant_id=tenant_id,
        job_id=reservation.job_id,
        expected_revision=0,
        new_state=BrokerJobState.QUEUED,
    )
    db_session.commit()
    assert queued.revision == 1

    factory = sessionmaker(bind=engine, expire_on_commit=False)
    barrier = Barrier(2)

    def transition(target_state):
        with factory() as session:
            barrier.wait(timeout=10)
            try:
                result = SqlBrokerJobStore(session).transition(
                    tenant_id=tenant_id,
                    job_id=reservation.job_id,
                    expected_revision=1,
                    new_state=target_state,
                )
                session.commit()
                return ("committed", result.state, result.revision)
            except BrokerJobStateError:
                session.rollback()
                return ("conflict", None, None)

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(
            transition, [BrokerJobState.STARTING, BrokerJobState.FAILED]
        ))

    assert sum(outcome[0] == "committed" for outcome in outcomes) == 1
    assert sum(outcome[0] == "conflict" for outcome in outcomes) == 1
    with factory() as session:
        durable = SqlBrokerJobStore(session).get(
            tenant_id=tenant_id, job_id=reservation.job_id
        )
        assert durable is not None
        assert durable.revision == 2
        assert durable.state in {BrokerJobState.STARTING, BrokerJobState.FAILED}
