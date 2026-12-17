"""PostgreSQL tests for fenced broker recovery lease ownership."""

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Barrier
from uuid import uuid4

import pytest
from sqlalchemy import func, update
from sqlalchemy.orm import sessionmaker

from aegis_cloud.broker_job_persistence_model import BrokerJob
from aegis_cloud.broker_job_state import BrokerJobState
from aegis_cloud.broker_recovery_lease_model import BrokerRecoveryLease
from aegis_cloud.models import Organization
from aegis_cloud.sql_broker_recovery_lease_store import (
    BrokerRecoveryLeaseError,
    SqlBrokerRecoveryLeaseStore,
)


def make_indeterminate_job(session):
    tenant = Organization(name=f"lease tenant {uuid4()}")
    session.add(tenant)
    session.flush()
    job = BrokerJob(
        id=uuid4(),
        tenant_id=tenant.id,
        idempotency_key=uuid4(),
        request_id=uuid4(),
        request_fingerprint="c" * 64,
        state=BrokerJobState.INDETERMINATE.value,
        revision=3,
    )
    session.add(job)
    session.flush()
    return tenant.id, job.id


def test_lease_acquire_renew_release_and_fencing_takeover(db_session):
    if db_session.get_bind().dialect.name != "postgresql":
        pytest.skip("recovery lease semantics require PostgreSQL")
    tenant_id, job_id = make_indeterminate_job(db_session)
    owner_a, owner_b = uuid4(), uuid4()
    store = SqlBrokerRecoveryLeaseStore(db_session)

    first = store.acquire(tenant_id=tenant_id, job_id=job_id, owner_id=owner_a)
    assert first is not None
    assert first.fencing_token == 1
    db_session.commit()

    with pytest.raises(BrokerRecoveryLeaseError, match="positive integer"):
        store.renew(
            tenant_id=tenant_id,
            job_id=job_id,
            owner_id=owner_a,
            fencing_token=True,
        )
    with pytest.raises(BrokerRecoveryLeaseError, match="positive integer"):
        store.release(
            tenant_id=tenant_id,
            job_id=job_id,
            owner_id=owner_a,
            fencing_token=0,
        )

    assert store.acquire(tenant_id=tenant_id, job_id=job_id, owner_id=owner_b) is None
    renewed = store.renew(
        tenant_id=tenant_id,
        job_id=job_id,
        owner_id=owner_a,
        fencing_token=first.fencing_token,
        lease_seconds=60,
    )
    assert renewed is not None
    assert renewed.fencing_token == first.fencing_token
    db_session.commit()

    assert store.renew(
        tenant_id=tenant_id,
        job_id=job_id,
        owner_id=owner_b,
        fencing_token=first.fencing_token,
    ) is None
    assert store.release(
        tenant_id=tenant_id,
        job_id=job_id,
        owner_id=owner_b,
        fencing_token=first.fencing_token,
    ) is False
    assert store.release(
        tenant_id=tenant_id,
        job_id=job_id,
        owner_id=owner_a,
        fencing_token=first.fencing_token,
    ) is True
    db_session.commit()

    second = store.acquire(tenant_id=tenant_id, job_id=job_id, owner_id=owner_b)
    assert second is not None
    assert second.fencing_token == 2
    db_session.commit()

    assert store.renew(
        tenant_id=tenant_id,
        job_id=job_id,
        owner_id=owner_a,
        fencing_token=first.fencing_token,
    ) is None
    assert store.release(
        tenant_id=tenant_id,
        job_id=job_id,
        owner_id=owner_a,
        fencing_token=first.fencing_token,
    ) is False


def test_expired_lease_can_be_taken_over_with_higher_fencing_token(db_session):
    if db_session.get_bind().dialect.name != "postgresql":
        pytest.skip("recovery lease semantics require PostgreSQL")
    tenant_id, job_id = make_indeterminate_job(db_session)
    owner_a, owner_b = uuid4(), uuid4()
    store = SqlBrokerRecoveryLeaseStore(db_session)
    first = store.acquire(tenant_id=tenant_id, job_id=job_id, owner_id=owner_a)
    assert first is not None
    db_session.commit()

    db_session.execute(
        update(BrokerRecoveryLease)
        .where(
            BrokerRecoveryLease.tenant_id == tenant_id,
            BrokerRecoveryLease.job_id == job_id,
        )
        .values(expires_at=func.now() - timedelta(seconds=1))
    )
    db_session.commit()

    successor = store.acquire(tenant_id=tenant_id, job_id=job_id, owner_id=owner_b)
    assert successor is not None
    assert successor.fencing_token == first.fencing_token + 1
    assert successor.owner_id == owner_b
    db_session.commit()
    durable = db_session.query(BrokerRecoveryLease).filter_by(
        tenant_id=tenant_id, job_id=job_id
    ).one()
    assert durable.fencing_token == first.fencing_token + 1
    assert durable.owner_id == owner_b


def test_recovery_lease_rejects_non_indeterminate_job_and_invalid_tenant(db_session):
    if db_session.get_bind().dialect.name != "postgresql":
        pytest.skip("recovery lease semantics require PostgreSQL")
    tenant = Organization(name=f"lease queued {uuid4()}")
    db_session.add(tenant)
    db_session.flush()
    job = BrokerJob(
        id=uuid4(),
        tenant_id=tenant.id,
        idempotency_key=uuid4(),
        request_id=uuid4(),
        request_fingerprint="d" * 64,
        state=BrokerJobState.QUEUED.value,
        revision=1,
    )
    db_session.add(job)
    db_session.flush()
    store = SqlBrokerRecoveryLeaseStore(db_session)

    with pytest.raises(BrokerRecoveryLeaseError, match="indeterminate job"):
        store.acquire(tenant_id=tenant.id, job_id=job.id, owner_id=uuid4())
    with pytest.raises(BrokerRecoveryLeaseError, match="not found"):
        store.acquire(tenant_id=uuid4(), job_id=job.id, owner_id=uuid4())
    with pytest.raises(BrokerRecoveryLeaseError, match="between 1 and 300"):
        store.acquire(
            tenant_id=tenant.id,
            job_id=job.id,
            owner_id=uuid4(),
            lease_seconds=0,
        )


def test_concurrent_lease_acquisition_has_one_owner(db_session):
    if db_session.get_bind().dialect.name != "postgresql":
        pytest.skip("concurrent lease acquisition semantics require PostgreSQL")
    tenant_id, job_id = make_indeterminate_job(db_session)
    db_session.commit()
    engine = db_session.get_bind()
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    barrier = Barrier(2)

    def acquire(owner_id):
        with factory() as session:
            barrier.wait(timeout=10)
            lease = SqlBrokerRecoveryLeaseStore(session).acquire(
                tenant_id=tenant_id,
                job_id=job_id,
                owner_id=owner_id,
            )
            session.commit()
            return lease

    owners = [uuid4(), uuid4()]
    with ThreadPoolExecutor(max_workers=2) as pool:
        leases = list(pool.map(acquire, owners))

    acquired = [lease for lease in leases if lease is not None]
    assert len(acquired) == 1
    assert acquired[0].fencing_token == 1
    durable = db_session.query(BrokerRecoveryLease).filter_by(
        tenant_id=tenant_id, job_id=job_id
    ).one()
    assert durable.owner_id == acquired[0].owner_id


def test_lease_cannot_be_renewed_after_job_leaves_indeterminate_state(db_session):
    if db_session.get_bind().dialect.name != "postgresql":
        pytest.skip("recovery lease semantics require PostgreSQL")
    tenant_id, job_id = make_indeterminate_job(db_session)
    owner_id = uuid4()
    store = SqlBrokerRecoveryLeaseStore(db_session)
    lease = store.acquire(tenant_id=tenant_id, job_id=job_id, owner_id=owner_id)
    assert lease is not None
    db_session.commit()

    job = db_session.get(BrokerJob, job_id)
    job.state = BrokerJobState.FAILED.value
    db_session.commit()

    assert store.renew(
        tenant_id=tenant_id,
        job_id=job_id,
        owner_id=owner_id,
        fencing_token=lease.fencing_token,
    ) is None
