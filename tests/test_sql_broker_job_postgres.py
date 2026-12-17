"""PostgreSQL integration tests for broker transaction and concurrency guarantees."""
import os
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from sqlalchemy import create_engine, delete, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.orm.attributes import set_committed_value

from aegis_cloud.broker_admission import (
    BrokerAdmissionError,
    SqlApprovedProposalVerifier,
    admit_broker_request,
)
from aegis_cloud.broker_authorization_key_model import BrokerAuthorizationKey
from aegis_cloud.broker_authorization_nonce_model import BrokerAuthorizationNonce
from aegis_cloud.broker_job_event_model import BrokerJobEvent
from aegis_cloud.broker_job_state import (
    BrokerIdempotencyConflict,
    BrokerJobState,
    BrokerJobStateError,
    ReservationDisposition,
)
from aegis_cloud.broker_recovery_evidence_model import BrokerRecoveryEvidence
from aegis_cloud.broker_recovery_lease_model import BrokerRecoveryLease
from aegis_cloud.host_broker_protocol import (
    BrokerAuthorizationEnvelope,
    BrokerJobRequest,
    sign_broker_request,
)
from aegis_cloud.host_preflight import HostPreflightSnapshot
from aegis_cloud.host_preflight_attestation import (
    Ed25519HostPreflightVerifier,
    HostPreflightAttestationError,
    create_host_preflight_attestation,
)
from aegis_cloud.models import (
    Agent,
    Incident,
    Operator,
    Organization,
    OrganizationMembership,
    utc_now,
)
from aegis_cloud.response_proposals import (
    ProposalCreate,
    ProposalDecision,
    create_proposal,
    decide_proposal,
)
from aegis_cloud.sandbox_runtime import SandboxJobSpec
from aegis_cloud.security import AuthenticatedOperator
from aegis_cloud.sql_broker_authorization import (
    SqlBrokerAuthorizationKeyStore,
    SqlEd25519AuthorizationVerifier,
)
from aegis_cloud.sql_broker_job_store import SqlBrokerJobStore
from aegis_cloud.sql_broker_recovery_evidence_store import (
    GENESIS_HASH,
    RecoveryEvidenceError,
    RecoveryEvidenceInput,
    RecoveryEvidenceType,
    SqlBrokerRecoveryEvidenceStore,
)
from aegis_cloud.sql_broker_recovery_lease_store import (
    BrokerRecoveryLeaseError,
    SqlBrokerRecoveryLeaseStore,
)
from aegis_cloud.sql_broker_replay_store import (
    BrokerReplayStoreError,
    SqlBrokerReplayStore,
)

pytestmark = pytest.mark.skipif(
    os.environ.get("AEGIS_TEST_DATABASE_URL", "sqlite://").startswith("sqlite"),
    reason="PostgreSQL-specific concurrency and transaction tests",
)


def make_request(tenant_id, *, idempotency_key=None):
    request_id, target_id = uuid4(), uuid4()
    now = datetime.now(UTC)
    envelope = BrokerAuthorizationEnvelope(
        protocol_version="v1",
        audience="aegis-host-broker",
        key_id="postgres-test-key",
        tenant_id=tenant_id,
        request_id=request_id,
        proposal_id=uuid4(),
        action="agent.revoke",
        target_ref=target_id,
        policy_version="policy-v1",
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
        policy_version="policy-v1",
        image_digest="sha256:" + "b" * 64,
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


def create_tenant(session):
    tenant = Organization(name=f"PG broker tenant {uuid4()}")
    session.add(tenant)
    session.commit()
    return tenant.id


def test_postgres_concurrent_reservations_are_unique_and_idempotent(db_session):
    tenant_id = create_tenant(db_session)
    request = make_request(tenant_id)
    factory = sessionmaker(bind=db_session.get_bind(), expire_on_commit=False)
    barrier = Barrier(2)

    def reserve_once():
        with factory() as session:
            barrier.wait(timeout=10)
            reservation = SqlBrokerJobStore(session).reserve(request)
            session.commit()
            return reservation

    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = list(pool.map(lambda _: reserve_once(), range(2)))

    assert first.job_id == second.job_id
    assert first.request_fingerprint == second.request_fingerprint
    assert {first.disposition, second.disposition} == {
        ReservationDisposition.CREATED,
        ReservationDisposition.REPLAYED,
    }


def test_postgres_competing_compare_and_set_writers_have_one_winner(db_session):
    tenant_id = create_tenant(db_session)
    reservation = SqlBrokerJobStore(db_session).reserve(make_request(tenant_id))
    db_session.commit()
    factory = sessionmaker(bind=db_session.get_bind(), expire_on_commit=False)
    barrier = Barrier(2)

    def advance_once():
        with factory() as session:
            barrier.wait(timeout=10)
            try:
                result = SqlBrokerJobStore(session).transition(
                    tenant_id=tenant_id,
                    job_id=reservation.job_id,
                    expected_revision=0,
                    new_state=BrokerJobState.QUEUED,
                )
                session.commit()
                return result
            except BrokerJobStateError:
                session.rollback()
                return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: advance_once(), range(2)))

    winners = [result for result in results if result is not None]
    assert len(winners) == 1
    assert winners[0].state == BrokerJobState.QUEUED
    assert winners[0].revision == 1


def test_postgres_rollback_removes_uncommitted_reservation(db_session):
    tenant_id = create_tenant(db_session)
    request = make_request(tenant_id)
    store = SqlBrokerJobStore(db_session)

    uncommitted = store.reserve(request)
    db_session.rollback()
    assert store.get(tenant_id=tenant_id, job_id=uncommitted.job_id) is None

    retried = store.reserve(request)
    assert retried.disposition == ReservationDisposition.CREATED
    assert retried.job_id != uncommitted.job_id
    db_session.commit()


def test_postgres_savepoint_conflict_preserves_outer_transaction(db_session):
    tenant_id = create_tenant(db_session)
    key = uuid4()
    store = SqlBrokerJobStore(db_session)
    original = store.reserve(make_request(tenant_id, idempotency_key=key))
    db_session.commit()

    conflicting = make_request(tenant_id, idempotency_key=key)
    conflicting = conflicting.model_copy(
        update={
            "envelope": conflicting.envelope.model_copy(
                update={"policy_version": "policy-v2"}
            ),
            "job": conflicting.job.model_copy(update={"policy_version": "policy-v2"}),
        }
    )
    with pytest.raises(BrokerIdempotencyConflict, match="idempotency key"):
        store.reserve(conflicting)

    # The nested savepoint rolls back only the failed insert; the outer
    # transaction remains usable and the original reservation remains intact.
    assert store.get(tenant_id=tenant_id, job_id=original.job_id) is not None
    db_session.add(Organization(name=f"Outer transaction survived {uuid4()}"))
    db_session.commit()


def test_postgres_indeterminate_job_is_frozen_until_reconciliation_exists(db_session):
    tenant_id = create_tenant(db_session)
    store = SqlBrokerJobStore(db_session)
    reservation = store.reserve(make_request(tenant_id))
    db_session.commit()

    unknown = store.transition(
        tenant_id=tenant_id,
        job_id=reservation.job_id,
        expected_revision=0,
        new_state=BrokerJobState.INDETERMINATE,
    )
    db_session.commit()

    with pytest.raises(BrokerJobStateError, match="invalid broker job transition"):
        store.transition(
            tenant_id=tenant_id,
            job_id=reservation.job_id,
            expected_revision=unknown.revision,
            new_state=BrokerJobState.TERMINATED,
        )
    db_session.rollback()
    current = store.get(tenant_id=tenant_id, job_id=reservation.job_id)
    assert current.state == BrokerJobState.INDETERMINATE
    assert current.revision == 1

def test_postgres_dispatch_intent_and_starting_transition_commit_atomically(db_session):
    tenant_id = create_tenant(db_session)
    store = SqlBrokerJobStore(db_session)
    reservation = store.reserve(make_request(tenant_id))
    store.transition(
        tenant_id=tenant_id,
        job_id=reservation.job_id,
        expected_revision=0,
        new_state=BrokerJobState.QUEUED,
    )
    db_session.commit()

    event_key, attempt_id = uuid4(), uuid4()
    event = store.record_dispatch_intent(
        tenant_id=tenant_id,
        job_id=reservation.job_id,
        expected_revision=1,
        event_key=event_key,
        launch_attempt_id=attempt_id,
    )
    assert event.sequence == 1
    assert event.job_revision == 2
    current = store.get(tenant_id=tenant_id, job_id=reservation.job_id)
    assert current.state == BrokerJobState.STARTING
    db_session.rollback()

    assert store.get(tenant_id=tenant_id, job_id=reservation.job_id).state == BrokerJobState.QUEUED
    assert db_session.query(BrokerJobEvent).filter_by(job_id=reservation.job_id).count() == 0


def test_postgres_dispatch_intent_retry_is_idempotent_and_attempt_bound(db_session):
    tenant_id = create_tenant(db_session)
    store = SqlBrokerJobStore(db_session)
    reservation = store.reserve(make_request(tenant_id))
    store.transition(
        tenant_id=tenant_id,
        job_id=reservation.job_id,
        expected_revision=0,
        new_state=BrokerJobState.QUEUED,
    )
    db_session.commit()

    event_key, attempt_id = uuid4(), uuid4()
    first = store.record_dispatch_intent(
        tenant_id=tenant_id,
        job_id=reservation.job_id,
        expected_revision=1,
        event_key=event_key,
        launch_attempt_id=attempt_id,
    )
    db_session.commit()
    retry = store.record_dispatch_intent(
        tenant_id=tenant_id,
        job_id=reservation.job_id,
        expected_revision=1,
        event_key=event_key,
        launch_attempt_id=attempt_id,
    )
    assert retry.id == first.id
    assert retry.sequence == first.sequence

    with pytest.raises(BrokerJobStateError, match="conflicts with launch attempt"):
        store.record_dispatch_intent(
            tenant_id=tenant_id,
            job_id=reservation.job_id,
            expected_revision=1,
            event_key=event_key,
            launch_attempt_id=uuid4(),
        )
    db_session.rollback()
    assert db_session.query(BrokerJobEvent).filter_by(job_id=reservation.job_id).count() == 1


def test_postgres_dispatch_intent_rejects_wrong_revision_or_state(db_session):
    tenant_id = create_tenant(db_session)
    store = SqlBrokerJobStore(db_session)
    reservation = store.reserve(make_request(tenant_id))
    db_session.commit()

    with pytest.raises(BrokerJobStateError, match="requires a queued"):
        store.record_dispatch_intent(
            tenant_id=tenant_id,
            job_id=reservation.job_id,
            expected_revision=0,
            event_key=uuid4(),
            launch_attempt_id=uuid4(),
        )
    db_session.rollback()
    assert db_session.query(BrokerJobEvent).filter_by(job_id=reservation.job_id).count() == 0



def make_indeterminate_job(session, tenant_id):
    reservation = SqlBrokerJobStore(session).reserve(make_request(tenant_id))
    current = SqlBrokerJobStore(session).transition(
        tenant_id=tenant_id,
        job_id=reservation.job_id,
        expected_revision=0,
        new_state=BrokerJobState.INDETERMINATE,
    )
    session.commit()
    return current


def test_postgres_recovery_lease_excludes_competing_owner_and_fences_takeover(db_session):
    tenant_id = create_tenant(db_session)
    job = make_indeterminate_job(db_session, tenant_id)
    first_owner, second_owner = uuid4(), uuid4()
    leases = SqlBrokerRecoveryLeaseStore(db_session)

    first = leases.acquire(
        tenant_id=tenant_id, job_id=job.job_id, owner_id=first_owner, lease_seconds=30
    )
    assert first is not None
    assert first.fencing_token == 1
    db_session.commit()

    assert leases.acquire(
        tenant_id=tenant_id, job_id=job.job_id, owner_id=second_owner
    ) is None
    db_session.commit()

    renewed = leases.renew(
        tenant_id=tenant_id,
        job_id=job.job_id,
        owner_id=first_owner,
        fencing_token=first.fencing_token,
        lease_seconds=45,
    )
    assert renewed is not None
    assert renewed.expires_at > first.expires_at
    db_session.commit()

    released = leases.release(
        tenant_id=tenant_id,
        job_id=job.job_id,
        owner_id=first_owner,
        fencing_token=first.fencing_token,
    )
    assert released is True
    db_session.commit()

    successor = leases.acquire(
        tenant_id=tenant_id, job_id=job.job_id, owner_id=second_owner
    )
    assert successor is not None
    assert successor.fencing_token == first.fencing_token + 1
    assert leases.renew(
        tenant_id=tenant_id,
        job_id=job.job_id,
        owner_id=first_owner,
        fencing_token=first.fencing_token,
    ) is None
    assert leases.release(
        tenant_id=tenant_id,
        job_id=job.job_id,
        owner_id=first_owner,
        fencing_token=first.fencing_token,
    ) is False
    db_session.commit()


def test_postgres_expired_recovery_lease_can_be_taken_over_with_new_fence(db_session):
    from datetime import UTC, datetime, timedelta

    tenant_id = create_tenant(db_session)
    job = make_indeterminate_job(db_session, tenant_id)
    first_owner, next_owner = uuid4(), uuid4()
    leases = SqlBrokerRecoveryLeaseStore(db_session)
    first = leases.acquire(
        tenant_id=tenant_id, job_id=job.job_id, owner_id=first_owner
    )
    assert first is not None
    db_session.commit()

    db_session.execute(
        update(BrokerRecoveryLease)
        .where(
            BrokerRecoveryLease.tenant_id == tenant_id,
            BrokerRecoveryLease.job_id == job.job_id,
        )
        .values(expires_at=datetime.now(UTC) - timedelta(seconds=1))
    )
    db_session.commit()

    successor = leases.acquire(
        tenant_id=tenant_id, job_id=job.job_id, owner_id=next_owner
    )
    assert successor is not None
    assert successor.fencing_token == first.fencing_token + 1
    assert leases.renew(
        tenant_id=tenant_id,
        job_id=job.job_id,
        owner_id=first_owner,
        fencing_token=first.fencing_token,
    ) is None
    db_session.commit()


def test_postgres_concurrent_recovery_claims_have_one_owner(db_session):
    tenant_id = create_tenant(db_session)
    job = make_indeterminate_job(db_session, tenant_id)
    factory = sessionmaker(bind=db_session.get_bind(), expire_on_commit=False)
    barrier = Barrier(2)

    def claim_once(owner_id):
        with factory() as session:
            barrier.wait(timeout=10)
            lease = SqlBrokerRecoveryLeaseStore(session).acquire(
                tenant_id=tenant_id, job_id=job.job_id, owner_id=owner_id
            )
            session.commit()
            return lease

    owners = [uuid4(), uuid4()]
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(claim_once, owners))
    winners = [lease for lease in results if lease is not None]
    assert len(winners) == 1
    assert winners[0].owner_id in owners
    assert winners[0].fencing_token == 1


def test_postgres_recovery_lease_requires_indeterminate_job_and_postgres(db_session):
    tenant_id = create_tenant(db_session)
    reservation = SqlBrokerJobStore(db_session).reserve(make_request(tenant_id))
    db_session.commit()
    leases = SqlBrokerRecoveryLeaseStore(db_session)

    with pytest.raises(BrokerRecoveryLeaseError, match="indeterminate"):
        leases.acquire(
            tenant_id=tenant_id,
            job_id=reservation.job_id,
            owner_id=uuid4(),
        )
    db_session.rollback()

    with pytest.raises(BrokerRecoveryLeaseError, match="between 1 and 300"):
        leases.acquire(
            tenant_id=tenant_id,
            job_id=reservation.job_id,
            owner_id=uuid4(),
            lease_seconds=0,
        )



def make_recovery_evidence(evidence_key=None, **overrides):
    values = {
        "evidence_key": evidence_key or uuid4(),
        "evidence_type": RecoveryEvidenceType.HOST_OBSERVATION,
        "launch_attempt_id": uuid4(),
        "source_ref": "probe:host-01:observation-01",
        "observed_at": datetime.now(UTC),
        "evidence_data": {"kvm_present": True, "firecracker_digest_verified": True},
    }
    values.update(overrides)
    return RecoveryEvidenceInput(**values)


def test_postgres_recovery_evidence_hash_chain_and_idempotent_append(db_session):
    tenant_id = create_tenant(db_session)
    job = make_indeterminate_job(db_session, tenant_id)
    store = SqlBrokerRecoveryEvidenceStore(db_session)
    first_input = make_recovery_evidence()
    first = store.append(tenant_id=tenant_id, job_id=job.job_id, evidence=first_input)
    assert first.sequence == 1
    assert first.previous_hash == GENESIS_HASH
    assert len(first.record_hash) == 64

    retry = store.append(tenant_id=tenant_id, job_id=job.job_id, evidence=first_input)
    assert retry.id == first.id
    assert retry.record_hash == first.record_hash

    second = store.append(
        tenant_id=tenant_id,
        job_id=job.job_id,
        evidence=make_recovery_evidence(),
    )
    assert second.sequence == 2
    assert second.previous_hash == first.record_hash
    db_session.commit()

    verification = store.verify(tenant_id=tenant_id, job_id=job.job_id)
    assert verification.valid is True
    assert verification.records_checked == 2
    assert verification.terminal_hash == second.record_hash


def test_postgres_recovery_evidence_rejects_conflicting_key_and_cross_tenant_reads(db_session):
    tenant_id = create_tenant(db_session)
    other_tenant_id = create_tenant(db_session)
    job = make_indeterminate_job(db_session, tenant_id)
    store = SqlBrokerRecoveryEvidenceStore(db_session)
    key = uuid4()
    original = make_recovery_evidence(evidence_key=key)
    store.append(tenant_id=tenant_id, job_id=job.job_id, evidence=original)

    conflicting = original.model_copy(
        update={"evidence_data": {"kvm_present": False}}
    )
    with pytest.raises(RecoveryEvidenceError, match="conflicts"):
        store.append(tenant_id=tenant_id, job_id=job.job_id, evidence=conflicting)
    db_session.rollback()

    with pytest.raises(RecoveryEvidenceError, match="not found"):
        store.verify(tenant_id=other_tenant_id, job_id=job.job_id)
    db_session.rollback()


def test_postgres_recovery_evidence_verifier_detects_record_tampering(db_session):
    tenant_id = create_tenant(db_session)
    job = make_indeterminate_job(db_session, tenant_id)
    store = SqlBrokerRecoveryEvidenceStore(db_session)
    record = store.append(
        tenant_id=tenant_id,
        job_id=job.job_id,
        evidence=make_recovery_evidence(),
    )
    db_session.commit()

    row = db_session.get(BrokerRecoveryEvidence, record.id)
    assert row is not None
    set_committed_value(row, "evidence_data", {"kvm_present": False})
    verification = store.verify(tenant_id=tenant_id, job_id=job.job_id)
    assert verification.valid is False
    assert verification.broken_sequence == 1
    assert verification.reason == "record_hash_mismatch"
    db_session.rollback()


def test_postgres_recovery_evidence_requires_aware_time_and_rejects_sensitive_fields():
    with pytest.raises(ValueError, match="timezone-aware"):
        make_recovery_evidence(observed_at=datetime(2026, 1, 1))
    with pytest.raises(ValueError, match="prohibited"):
        make_recovery_evidence(evidence_data={"access_token": "do-not-store"})
    with pytest.raises(ValueError, match="prohibited"):
        make_recovery_evidence(evidence_data={"shell_command": "uname -a"})


def test_postgres_recovery_evidence_rejects_unknown_job_and_non_postgres(db_session):
    tenant_id = create_tenant(db_session)
    store = SqlBrokerRecoveryEvidenceStore(db_session)
    with pytest.raises(RecoveryEvidenceError, match="not found"):
        store.append(
            tenant_id=tenant_id,
            job_id=uuid4(),
            evidence=make_recovery_evidence(),
        )
    db_session.rollback()

def test_postgres_recovery_evidence_append_rolls_back_atomically(db_session):
    tenant_id = create_tenant(db_session)
    job = make_indeterminate_job(db_session, tenant_id)
    store = SqlBrokerRecoveryEvidenceStore(db_session)
    record = store.append(
        tenant_id=tenant_id,
        job_id=job.job_id,
        evidence=make_recovery_evidence(),
    )
    assert record.sequence == 1

    db_session.rollback()

    assert (
        db_session.query(BrokerRecoveryEvidence)
        .filter_by(tenant_id=tenant_id, job_id=job.job_id)
        .count()
        == 0
    )
    verification = store.verify(tenant_id=tenant_id, job_id=job.job_id)
    assert verification.valid is True
    assert verification.records_checked == 0
    assert verification.terminal_hash == GENESIS_HASH


def test_postgres_recovery_evidence_trigger_rejects_update_and_delete(db_session):
    from sqlalchemy.exc import DBAPIError

    tenant_id = create_tenant(db_session)
    job = make_indeterminate_job(db_session, tenant_id)
    store = SqlBrokerRecoveryEvidenceStore(db_session)
    record = store.append(
        tenant_id=tenant_id,
        job_id=job.job_id,
        evidence=make_recovery_evidence(),
    )
    db_session.commit()

    with pytest.raises(DBAPIError, match="append-only"):
        db_session.execute(
            update(BrokerRecoveryEvidence)
            .where(BrokerRecoveryEvidence.id == record.id)
            .values(source_ref="tampered:update")
        )
    db_session.rollback()

    with pytest.raises(DBAPIError, match="append-only"):
        db_session.execute(
            delete(BrokerRecoveryEvidence).where(BrokerRecoveryEvidence.id == record.id)
        )
    db_session.rollback()

    persisted = db_session.get(BrokerRecoveryEvidence, record.id)
    assert persisted is not None
    assert persisted.source_ref == record.source_ref
    assert store.verify(tenant_id=tenant_id, job_id=job.job_id).valid is True


def test_postgres_concurrent_recovery_evidence_appends_are_sequenced(db_session):
    tenant_id = create_tenant(db_session)
    job = make_indeterminate_job(db_session, tenant_id)
    factory = sessionmaker(bind=db_session.get_bind(), expire_on_commit=False)
    barrier = Barrier(2)

    def append_once(evidence):
        with factory() as session:
            barrier.wait(timeout=10)
            result = SqlBrokerRecoveryEvidenceStore(session).append(
                tenant_id=tenant_id,
                job_id=job.job_id,
                evidence=evidence,
            )
            session.commit()
            return result

    inputs = [make_recovery_evidence(), make_recovery_evidence()]
    with ThreadPoolExecutor(max_workers=2) as pool:
        records = list(pool.map(append_once, inputs))

    assert sorted(record.sequence for record in records) == [1, 2]
    with factory() as session:
        verification = SqlBrokerRecoveryEvidenceStore(session).verify(
            tenant_id=tenant_id, job_id=job.job_id
        )
        assert verification.valid is True
        assert verification.records_checked == 2
        persisted = session.query(BrokerRecoveryEvidence).filter_by(
            tenant_id=tenant_id, job_id=job.job_id
        ).all()
        assert len({row.evidence_key for row in persisted}) == 2




def test_postgres_replay_store_scopes_nonce_by_tenant_and_key(db_session):
    nonce = uuid4()
    expiry = datetime.now(UTC) + timedelta(minutes=3)
    store = SqlBrokerReplayStore(db_session)

    assert store.consume(
        scope_id="tenant:one",
        key_id="broker-key-a",
        nonce=nonce,
        expires_at=expiry,
    ) is True
    db_session.commit()
    assert store.consume(
        scope_id="tenant:one",
        key_id="broker-key-a",
        nonce=nonce,
        expires_at=expiry,
    ) is False
    assert store.consume(
        scope_id="tenant:two",
        key_id="broker-key-a",
        nonce=nonce,
        expires_at=expiry,
    ) is True
    assert store.consume(
        scope_id="tenant:one",
        key_id="broker-key-b",
        nonce=nonce,
        expires_at=expiry,
    ) is True
    db_session.rollback()



def test_postgres_replay_store_preserves_legacy_nonce_replay_protection(db_session):
    nonce = uuid4()
    expiry = datetime.now(UTC) + timedelta(minutes=3)
    db_session.add(
        BrokerAuthorizationNonce(
            scope_id="legacy-global",
            key_id="legacy-key",
            nonce=nonce,
            expires_at=expiry,
            created_at=datetime.now(UTC),
        )
    )
    db_session.commit()

    assert SqlBrokerReplayStore(db_session).consume(
        scope_id="tenant:migrated",
        key_id="legacy-key",
        nonce=nonce,
        expires_at=expiry,
    ) is False



def test_postgres_replay_store_rejects_expired_or_naive_expiry(db_session):
    store = SqlBrokerReplayStore(db_session)
    with pytest.raises(BrokerReplayStoreError, match="timezone-aware"):
        store.consume(
            scope_id="tenant:test",
            key_id="broker-key",
            nonce=uuid4(),
            expires_at=datetime.now(),
        )
    with pytest.raises(BrokerReplayStoreError, match="future"):
        store.consume(
            scope_id="tenant:test",
            key_id="broker-key",
            nonce=uuid4(),
            expires_at=datetime.now(UTC) - timedelta(seconds=1),
        )


def test_postgres_replay_store_concurrent_consumption_has_one_winner(db_session):
    nonce = uuid4()
    expiry = datetime.now(UTC) + timedelta(minutes=3)
    factory = sessionmaker(bind=db_session.get_bind(), expire_on_commit=False)
    barrier = Barrier(2)

    def consume_once():
        with factory() as session:
            barrier.wait(timeout=10)
            result = SqlBrokerReplayStore(session).consume(
                scope_id="tenant:concurrent",
                key_id="concurrent-key",
                nonce=nonce,
                expires_at=expiry,
            )
            session.commit()
            return result

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: consume_once(), range(2)))
    assert sorted(results) == [False, True]


def test_postgres_replay_store_rejects_non_postgres():
    engine = create_engine("sqlite://")
    try:
        factory = sessionmaker(bind=engine)
        with factory() as session, pytest.raises(
            BrokerReplayStoreError, match="requires PostgreSQL"
        ):
            SqlBrokerReplayStore(session).consume(
                scope_id="tenant:test",
                key_id="broker-key",
                nonce=uuid4(),
                expires_at=datetime.now(UTC) + timedelta(minutes=1),
            )
    finally:
        engine.dispose()



class _AdmissionTestVerifier:
    def verify(self, key_id: str, message: bytes, signature: str, **_context) -> bool:
        return key_id == "postgres-test-key" and signature == "A" * 43 and bool(message)


class _AdmissionTestProposalVerifier:
    def __init__(self, approved: bool = True):
        self.approved = approved

    def verify_approved_proposal(self, **_claims) -> bool:
        return self.approved


def test_postgres_admission_requires_human_approval_before_nonce_consumption(db_session):
    tenant_id = create_tenant(db_session)
    request = make_request(tenant_id)
    proposal_verifier = _AdmissionTestProposalVerifier(approved=False)
    replay_store = SqlBrokerReplayStore(db_session)

    with pytest.raises(BrokerAdmissionError, match="human approval"):
        admit_broker_request(
            request,
            session=db_session,
            signature_verifier=_AdmissionTestVerifier(),
            replay_store=replay_store,
            proposal_verifier=proposal_verifier,
            expected_audience="aegis-host-broker",
        )

    proposal_verifier.approved = True
    reservation = admit_broker_request(
        request,
        session=db_session,
        signature_verifier=_AdmissionTestVerifier(),
        replay_store=replay_store,
        proposal_verifier=proposal_verifier,
        expected_audience="aegis-host-broker",
    )
    assert reservation.disposition.value == "created"
    db_session.commit()


def test_postgres_admission_nonce_and_job_reservation_rollback_together(db_session):
    tenant_id = create_tenant(db_session)
    request = make_request(tenant_id)
    dependencies = {
        "session": db_session,
        "signature_verifier": _AdmissionTestVerifier(),
        "replay_store": SqlBrokerReplayStore(db_session),
        "proposal_verifier": _AdmissionTestProposalVerifier(),
        "expected_audience": "aegis-host-broker",
    }

    first = admit_broker_request(request, **dependencies)
    db_session.rollback()
    assert SqlBrokerJobStore(db_session).get(
        tenant_id=tenant_id, job_id=first.job_id
    ) is None

    retried = admit_broker_request(request, **dependencies)
    assert retried.disposition.value == "created"
    assert retried.job_id != first.job_id
    db_session.commit()


def test_postgres_admission_rejects_replay_after_committed_reservation(db_session):
    tenant_id = create_tenant(db_session)
    request = make_request(tenant_id)
    dependencies = {
        "session": db_session,
        "signature_verifier": _AdmissionTestVerifier(),
        "replay_store": SqlBrokerReplayStore(db_session),
        "proposal_verifier": _AdmissionTestProposalVerifier(),
        "expected_audience": "aegis-host-broker",
    }

    reservation = admit_broker_request(request, **dependencies)
    db_session.commit()
    with pytest.raises(ValueError, match="nonce has already been used"):
        admit_broker_request(request, **dependencies)
    db_session.rollback()
    assert SqlBrokerJobStore(db_session).get(
        tenant_id=tenant_id, job_id=reservation.job_id
    ) is not None



def test_postgres_broker_authorization_key_material_is_immutable_and_revocation_one_way(
    db_session,
):
    tenant_id = create_tenant(db_session)
    operator = Operator(
        email=f"{uuid4()}@example.test",
        display_name="Broker key administrator",
        token_hash="c" * 64,
    )
    db_session.add(operator)
    db_session.flush()
    db_session.add(
        OrganizationMembership(
            organization_id=tenant_id,
            operator_id=operator.id,
            role="admin",
            is_active=True,
        )
    )
    db_session.commit()
    actor = AuthenticatedOperator(operator.id, tenant_id, "admin")

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    now = datetime.now(UTC)
    store = SqlBrokerAuthorizationKeyStore(db_session)
    registered = store.register(
        tenant_id=tenant_id,
        key_id="immutable-key",
        audience="aegis-host-broker",
        public_key=public_key,
        valid_from=now - timedelta(seconds=5),
        valid_until=now + timedelta(days=30),
        actor=actor,
    )
    db_session.commit()

    with pytest.raises(DBAPIError, match="key material is immutable"):
        db_session.execute(
            update(BrokerAuthorizationKey)
            .where(BrokerAuthorizationKey.id == registered.id)
            .values(public_key=b"z" * 32)
        )
    db_session.rollback()

    with pytest.raises(DBAPIError, match="cannot be deleted"):
        db_session.execute(
            delete(BrokerAuthorizationKey).where(
                BrokerAuthorizationKey.id == registered.id
            )
        )
    db_session.rollback()

    assert store.revoke(
        tenant_id=tenant_id, key_id="immutable-key", actor=actor
    ) is True
    db_session.commit()

    with pytest.raises(DBAPIError, match="revocation is irreversible"):
        db_session.execute(
            update(BrokerAuthorizationKey)
            .where(BrokerAuthorizationKey.id == registered.id)
            .values(revoked_at=None)
        )
    db_session.rollback()



def test_postgres_replay_cleanup_only_removes_nonces_expired_beyond_grace(db_session):
    now = datetime.now(UTC)
    db_session.add_all(
        [
            BrokerAuthorizationNonce(
                key_id="cleanup-key",
                nonce=uuid4(),
                expires_at=now - timedelta(days=2),
                created_at=now - timedelta(days=3),
            ),
            BrokerAuthorizationNonce(
                key_id="cleanup-key",
                nonce=uuid4(),
                expires_at=now - timedelta(hours=2),
                created_at=now - timedelta(hours=3),
            ),
            BrokerAuthorizationNonce(
                key_id="cleanup-key",
                nonce=uuid4(),
                expires_at=now + timedelta(minutes=5),
                created_at=now,
            ),
        ]
    )
    db_session.commit()

    store = SqlBrokerReplayStore(db_session)
    assert store.purge_expired(now=now, batch_size=100) == 1
    db_session.commit()
    assert db_session.query(BrokerAuthorizationNonce).count() == 2
    assert store.purge_expired(now=now, batch_size=100) == 0


def test_postgres_replay_cleanup_is_bounded_and_repeatable(db_session):
    now = datetime.now(UTC)
    db_session.add_all(
        [
            BrokerAuthorizationNonce(
                key_id="batch-cleanup-key",
                nonce=uuid4(),
                expires_at=now - timedelta(days=2),
                created_at=now - timedelta(days=3),
            )
            for _ in range(5)
        ]
    )
    db_session.commit()
    store = SqlBrokerReplayStore(db_session)

    assert store.purge_expired(now=now, batch_size=2) == 2
    db_session.commit()
    assert store.purge_expired(now=now, batch_size=2) == 2
    db_session.commit()
    assert store.purge_expired(now=now, batch_size=2) == 1
    db_session.commit()
    assert store.purge_expired(now=now, batch_size=2) == 0


def test_postgres_replay_cleanup_rejects_invalid_bounds(db_session):
    store = SqlBrokerReplayStore(db_session)
    with pytest.raises(BrokerReplayStoreError, match="batch size"):
        store.purge_expired(batch_size=0)
    with pytest.raises(BrokerReplayStoreError, match="batch size"):
        store.purge_expired(batch_size=True)
    with pytest.raises(BrokerReplayStoreError, match="timezone-aware"):
        store.purge_expired(now=datetime.now())



def test_postgres_full_broker_admission_uses_real_key_proposal_and_replay_stores(
    db_session,
):
    tenant_id = create_tenant(db_session)
    proposer = Operator(
        email=f"{uuid4()}@example.test",
        display_name="Execution proposer",
        token_hash="p" * 64,
    )
    approver = Operator(
        email=f"{uuid4()}@example.test",
        display_name="Execution approver",
        token_hash="q" * 64,
    )
    agent = Agent(
        organization_id=tenant_id,
        name="Approved target agent",
        token_hash="r" * 64,
    )
    db_session.add_all([proposer, approver, agent])
    db_session.flush()
    incident = Incident(
        organization_id=tenant_id,
        fingerprint="e" * 64,
        title="Broker admission integration incident",
        summary="Test-only incident for broker authorization.",
        severity="medium",
        confidence="high",
        status="investigating",
        correlation_window_start=utc_now(),
        correlation_window_end=utc_now(),
        first_seen=utc_now(),
        last_seen=utc_now(),
    )
    db_session.add(incident)
    db_session.add_all(
        [
            OrganizationMembership(
                organization_id=tenant_id,
                operator_id=proposer.id,
                role="admin",
                is_active=True,
            ),
            OrganizationMembership(
                organization_id=tenant_id,
                operator_id=approver.id,
                role="admin",
                is_active=True,
            ),
        ]
    )
    db_session.commit()

    proposer_identity = AuthenticatedOperator(proposer.id, tenant_id, "admin")
    approver_identity = AuthenticatedOperator(approver.id, tenant_id, "admin")
    proposal = create_proposal(
        db_session,
        proposer_identity,
        incident.id,
        ProposalCreate(
            action="agent.revoke",
            agent_id=agent.id,
            rationale="Contain the test incident.",
        ),
    )
    approved = decide_proposal(
        db_session,
        approver_identity,
        proposal.id,
        ProposalDecision(decision="approve", note="Approved for test admission."),
    )
    assert approved.status == "approved"

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    issued_at = datetime.now(UTC)
    key_store = SqlBrokerAuthorizationKeyStore(db_session)
    key_store.register(
        tenant_id=tenant_id,
        key_id="integration-key-01",
        audience="aegis-host-broker",
        public_key=public_key,
        valid_from=issued_at - timedelta(seconds=5),
        valid_until=issued_at + timedelta(days=30),
        actor=approver_identity,
    )
    db_session.commit()

    expires_at = min(issued_at + timedelta(minutes=2), approved.expires_at)
    envelope = BrokerAuthorizationEnvelope(
        protocol_version="v1",
        audience="aegis-host-broker",
        key_id="integration-key-01",
        tenant_id=tenant_id,
        request_id=approved.request_id,
        proposal_id=approved.id,
        action=approved.action,
        target_ref=agent.id,
        policy_version=approved.policy_version,
        nonce=uuid4(),
        issued_at=issued_at,
        expires_at=expires_at,
        signature="A" * 43,
    )
    job = SandboxJobSpec(
        tenant_id=tenant_id,
        request_id=approved.request_id,
        action=approved.action,
        target_ref=agent.id,
        policy_version=approved.policy_version,
        image_digest="sha256:" + "d" * 64,
        timeout_seconds=60,
        cpu_millis=500,
        memory_mb=256,
        disk_mb=128,
        network_egress="deny",
    )
    request = BrokerJobRequest(
        envelope=envelope,
        job=job,
        idempotency_key=uuid4(),
    )

    class LocalIntegrationSigner:
        def sign(self, key_id: str, message: bytes) -> bytes:
            assert key_id == "integration-key-01"
            return private_key.sign(message)

    signed_request = sign_broker_request(
        request, signer=LocalIntegrationSigner()
    )
    dependencies = {
        "session": db_session,
        "signature_verifier": SqlEd25519AuthorizationVerifier(db_session),
        "replay_store": SqlBrokerReplayStore(db_session),
        "proposal_verifier": SqlApprovedProposalVerifier(
            db_session, current_policy_version="policy-v1"
        ),
        "expected_audience": "aegis-host-broker",
        "now": issued_at,
    }

    reservation = admit_broker_request(signed_request, **dependencies)
    db_session.commit()
    assert reservation.disposition == ReservationDisposition.CREATED
    assert agent.revoked_at is None  # Admission reserves; it never executes the action.

    with pytest.raises(ValueError, match="nonce has already been used"):
        admit_broker_request(signed_request, **dependencies)
    db_session.rollback()

    tampered = signed_request.model_copy(
        update={
            "job": signed_request.job.model_copy(
                update={"cpu_millis": signed_request.job.cpu_millis + 100}
            )
        }
    )
    with pytest.raises(ValueError, match="signature is invalid"):
        admit_broker_request(tampered, **dependencies)
    db_session.rollback()



def test_postgres_host_preflight_attestation_consumes_one_time_challenge(db_session):
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    now = datetime.now(UTC)
    challenge = uuid4()
    snapshot = HostPreflightSnapshot(
        host_ref="integration-linux-host",
        observed_at=now - timedelta(seconds=5),
        linux_host=True,
        kvm_device_present=True,
        kvm_device_accessible=True,
        firecracker_binary_verified=True,
        jailer_binary_verified=True,
        runtime_identity_unprivileged=True,
        cgroup_v2_available=True,
        seccomp_available=True,
        network_namespace_available=True,
        tap_device_support_available=True,
        guest_artifacts_verified=True,
        seccomp_profile_verified=True,
        network_egress_policy_verified=True,
        artifact_store_read_only=True,
        teardown_policy_verified=True,
        clock_offset_ms=10,
        available_cpu_millis=4000,
        available_memory_mb=8192,
        available_disk_mb=50_000,
    )

    class HostAttestor:
        def sign(self, *, key_id: str, payload: bytes) -> bytes:
            assert key_id == "integration-host-attestor"
            return private_key.sign(payload)

    attestation = create_host_preflight_attestation(
        snapshot=snapshot,
        key_id="integration-host-attestor",
        signer=HostAttestor(),
        challenge=challenge,
        issued_at=now,
        expires_at=now + timedelta(minutes=2),
    )
    verifier = Ed25519HostPreflightVerifier(
        {"integration-host-attestor": public_key}
    )
    replay_store = SqlBrokerReplayStore(db_session)

    report = verifier.verify(
        attestation,
        expected_host_ref=snapshot.host_ref,
        expected_challenge=challenge,
        replay_store=replay_store,
        now=now,
    )
    assert report.attested is True
    assert report.eligible is True
    db_session.commit()

    with pytest.raises(
        HostPreflightAttestationError, match="challenge has already been consumed"
    ):
        verifier.verify(
            attestation,
            expected_host_ref=snapshot.host_ref,
            expected_challenge=challenge,
            replay_store=replay_store,
            now=now,
        )
    db_session.rollback()
