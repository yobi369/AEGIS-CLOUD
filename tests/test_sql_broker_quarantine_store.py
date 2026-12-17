"""PostgreSQL integration tests for durable quarantine and release authorization."""
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier
from uuid import uuid4

import pytest
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from aegis_cloud.broker_job_persistence_model import BrokerJob
from aegis_cloud.broker_quarantine_model import (
    BrokerQuarantineCase,
    BrokerQuarantineReleaseAuthorization,
)
from aegis_cloud.broker_recovery_lease_model import BrokerRecoveryLease
from aegis_cloud.models import Organization
from aegis_cloud.sql_broker_quarantine_store import (
    BrokerQuarantineError,
    SqlBrokerQuarantineStore,
)
from aegis_cloud.sql_broker_recovery_evidence_store import (
    RecoveryEvidenceInput,
    RecoveryEvidenceType,
    SqlBrokerRecoveryEvidenceStore,
)


def make_quarantine_context(session):
    if session.get_bind().dialect.name != "postgresql":
        pytest.skip("durable quarantine transactions require PostgreSQL")
    now = datetime.now(UTC)
    tenant_id = uuid4()
    job_id = uuid4()
    attempt_id = uuid4()
    owner_id = uuid4()
    session.add(Organization(id=tenant_id, name="Quarantine test tenant"))
    session.flush()
    session.add(
        BrokerJob(
            id=job_id,
            tenant_id=tenant_id,
            idempotency_key=uuid4(),
            request_id=uuid4(),
            request_fingerprint="a" * 64,
            state="indeterminate",
            revision=3,
            created_at=now,
            updated_at=now,
        )
    )
    session.flush()
    evidence = SqlBrokerRecoveryEvidenceStore(session).append(
        tenant_id=tenant_id,
        job_id=job_id,
        evidence=RecoveryEvidenceInput(
            evidence_key=uuid4(),
            evidence_type=RecoveryEvidenceType.RESOURCE_INVENTORY,
            launch_attempt_id=attempt_id,
            source_ref="observer:host-17",
            observed_at=now,
            evidence_data={
                "host_ref": "host-17",
                "inventory_complete": False,
                "ownership_ambiguous": True,
                "all_resources_match_job": False,
            },
        ),
    )
    session.flush()
    return {
        "tenant_id": tenant_id,
        "job_id": job_id,
        "attempt_id": attempt_id,
        "owner_id": owner_id,
        "evidence_id": evidence.id,
        "evidence_hash": evidence.record_hash,
        "now": now,
    }


def recommend_case(session, context):
    return SqlBrokerQuarantineStore(session).recommend(
        tenant_id=context["tenant_id"],
        job_id=context["job_id"],
        launch_attempt_id=context["attempt_id"],
        host_ref="host-17",
        evidence_record_id=context["evidence_id"],
        evidence_hash=context["evidence_hash"],
        reason_code="inventory_ownership_ambiguous",
        idempotency_key=uuid4(),
    )


def authorize_case(session, context, case):
    return SqlBrokerQuarantineStore(session).authorize_release(
        tenant_id=context["tenant_id"],
        case_id=case.id,
        authorization_id=uuid4(),
        approver_id=uuid4(),
        authorization_evidence_ref="approval:incident-123",
        evidence_hash=context["evidence_hash"],
        proof_hash="c" * 64,
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
    )


def add_recovery_lease(session, context):
    session.add(
        BrokerRecoveryLease(
            id=uuid4(),
            tenant_id=context["tenant_id"],
            job_id=context["job_id"],
            owner_id=context["owner_id"],
            fencing_token=7,
            acquired_at=datetime.now(UTC),
            expires_at=datetime.now(UTC) + timedelta(minutes=2),
        )
    )
    session.flush()


def test_quarantine_recommendation_is_durable_and_idempotent(db_session):
    context = make_quarantine_context(db_session)
    store = SqlBrokerQuarantineStore(db_session)
    idempotency_key = uuid4()
    arguments = {
        "tenant_id": context["tenant_id"],
        "job_id": context["job_id"],
        "launch_attempt_id": context["attempt_id"],
        "host_ref": "host-17",
        "evidence_record_id": context["evidence_id"],
        "evidence_hash": context["evidence_hash"],
        "reason_code": "inventory_ownership_ambiguous",
        "idempotency_key": idempotency_key,
    }
    first = store.recommend(**arguments)
    second = store.recommend(**arguments)
    assert first.id == second.id
    assert first.status == "active"
    assert db_session.query(BrokerQuarantineCase).count() == 1


def test_database_rejects_evidence_from_another_tenant_or_job(db_session):
    context = make_quarantine_context(db_session)
    other_tenant_id = uuid4()
    other_job_id = uuid4()
    now = datetime.now(UTC)
    db_session.add(Organization(id=other_tenant_id, name="Other quarantine tenant"))
    db_session.flush()
    db_session.add(
        BrokerJob(
            id=other_job_id,
            tenant_id=other_tenant_id,
            idempotency_key=uuid4(),
            request_id=uuid4(),
            request_fingerprint="b" * 64,
            state="indeterminate",
            revision=1,
            created_at=now,
            updated_at=now,
        )
    )
    db_session.flush()

    db_session.add(
        BrokerQuarantineCase(
            id=uuid4(),
            tenant_id=other_tenant_id,
            job_id=other_job_id,
            launch_attempt_id=uuid4(),
            host_ref="host-17",
            evidence_record_id=context["evidence_id"],
            evidence_hash=context["evidence_hash"],
            reason_code="inventory_ownership_ambiguous",
            idempotency_key=uuid4(),
            status="active",
            created_at=now,
        )
    )
    with pytest.raises(IntegrityError):
        db_session.flush()
    db_session.rollback()


def test_quarantine_rejects_inventory_for_another_host(db_session):
    context = make_quarantine_context(db_session)
    with pytest.raises(BrokerQuarantineError, match="host identity"):
        SqlBrokerQuarantineStore(db_session).recommend(
            tenant_id=context["tenant_id"],
            job_id=context["job_id"],
            launch_attempt_id=context["attempt_id"],
            host_ref="different-host",
            evidence_record_id=context["evidence_id"],
            evidence_hash=context["evidence_hash"],
            reason_code="inventory_ownership_ambiguous",
            idempotency_key=uuid4(),
        )


def test_release_requires_a_current_fencing_lease(db_session):
    context = make_quarantine_context(db_session)
    case = recommend_case(db_session, context)
    approval = authorize_case(db_session, context, case)
    with pytest.raises(BrokerQuarantineError, match="current recovery lease fence"):
        SqlBrokerQuarantineStore(db_session).release_record(
            tenant_id=context["tenant_id"],
            case_id=case.id,
            authorization_id=approval.authorization_id,
            owner_id=context["owner_id"],
            fencing_token=6,
        )


def test_concurrent_recommendations_create_only_one_case_for_attempt(db_session):
    context = make_quarantine_context(db_session)
    engine = db_session.get_bind()
    db_session.commit()
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    barrier = Barrier(2)

    def recommend():
        with factory() as session:
            barrier.wait()
            try:
                receipt = SqlBrokerQuarantineStore(session).recommend(
                    tenant_id=context["tenant_id"],
                    job_id=context["job_id"],
                    launch_attempt_id=context["attempt_id"],
                    host_ref="host-17",
                    evidence_record_id=context["evidence_id"],
                    evidence_hash=context["evidence_hash"],
                    reason_code="inventory_ownership_ambiguous",
                    idempotency_key=uuid4(),
                )
                session.commit()
                return ("created", receipt.id)
            except BrokerQuarantineError:
                session.rollback()
                return ("rejected", None)

    with ThreadPoolExecutor(max_workers=2) as executor:
        outcomes = list(executor.map(lambda _: recommend(), range(2)))

    assert sorted(outcome[0] for outcome in outcomes) == ["created", "rejected"]
    with factory() as session:
        assert session.query(BrokerQuarantineCase).count() == 1


def test_concurrent_release_attempts_consume_authorization_once(db_session):
    context = make_quarantine_context(db_session)
    case = recommend_case(db_session, context)
    approval = authorize_case(db_session, context, case)
    add_recovery_lease(db_session, context)
    engine = db_session.get_bind()
    db_session.commit()
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    barrier = Barrier(2)

    def release():
        with factory() as session:
            barrier.wait()
            try:
                receipt = SqlBrokerQuarantineStore(session).release_record(
                    tenant_id=context["tenant_id"],
                    case_id=case.id,
                    authorization_id=approval.authorization_id,
                    owner_id=context["owner_id"],
                    fencing_token=7,
                )
                session.commit()
                return ("released", receipt.id)
            except BrokerQuarantineError:
                session.rollback()
                return ("rejected", None)

    with ThreadPoolExecutor(max_workers=2) as executor:
        outcomes = list(executor.map(lambda _: release(), range(2)))

    assert sorted(outcome[0] for outcome in outcomes) == ["rejected", "released"]
    with factory() as session:
        stored_case = session.get(BrokerQuarantineCase, case.id)
        stored_approval = session.query(BrokerQuarantineReleaseAuthorization).one()
        assert stored_case.status == "released"
        assert stored_approval.consumed_at is not None


def test_release_requires_latest_evidence_and_consumes_approval_once(db_session):
    context = make_quarantine_context(db_session)
    case = recommend_case(db_session, context)
    approval = authorize_case(db_session, context, case)
    add_recovery_lease(db_session, context)
    store = SqlBrokerQuarantineStore(db_session)
    released = store.release_record(
        tenant_id=context["tenant_id"],
        case_id=case.id,
        authorization_id=approval.authorization_id,
        owner_id=context["owner_id"],
        fencing_token=7,
    )
    assert released.status == "released"
    assert released.release_authorization_id == approval.authorization_id
    stored_approval = db_session.query(BrokerQuarantineReleaseAuthorization).one()
    assert stored_approval.consumed_at is not None
    with pytest.raises(BrokerQuarantineError, match="not active"):
        store.release_record(
            tenant_id=context["tenant_id"],
            case_id=case.id,
            authorization_id=approval.authorization_id,
            owner_id=context["owner_id"],
            fencing_token=7,
        )

def test_release_is_blocked_after_newer_job_evidence_arrives(db_session):
    context = make_quarantine_context(db_session)
    case = recommend_case(db_session, context)
    approval = authorize_case(db_session, context, case)
    add_recovery_lease(db_session, context)
    SqlBrokerRecoveryEvidenceStore(db_session).append(
        tenant_id=context["tenant_id"],
        job_id=context["job_id"],
        evidence=RecoveryEvidenceInput(
            evidence_key=uuid4(),
            evidence_type=RecoveryEvidenceType.HOST_OBSERVATION,
            launch_attempt_id=context["attempt_id"],
            source_ref="observer:host-17",
            observed_at=datetime.now(UTC),
            evidence_data={"host_ref": "host-17", "observation": "changed"},
        ),
    )
    with pytest.raises(BrokerQuarantineError, match="latest verified job evidence"):
        SqlBrokerQuarantineStore(db_session).release_record(
            tenant_id=context["tenant_id"],
            case_id=case.id,
            authorization_id=approval.authorization_id,
            owner_id=context["owner_id"],
            fencing_token=7,
        )
