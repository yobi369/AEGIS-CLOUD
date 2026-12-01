"""Tests for the fail-closed broker startup recovery gate."""

from uuid import uuid4

import pytest

from aegis_cloud.broker_job_event_model import BrokerJobEvent
from aegis_cloud.broker_job_persistence_model import BrokerJob
from aegis_cloud.broker_job_state import BrokerJobState
from aegis_cloud.broker_startup_recovery_gate import (
    BrokerStartupRecoveryGateError,
    inspect_broker_startup_recovery,
    require_broker_startup_ready,
)
from aegis_cloud.models import Organization


def make_job(session, tenant_id, state):
    job = BrokerJob(
        id=uuid4(),
        tenant_id=tenant_id,
        idempotency_key=uuid4(),
        request_id=uuid4(),
        request_fingerprint="a" * 64,
        state=state.value,
        revision=0,
    )
    session.add(job)
    session.flush()
    return job


def test_startup_gate_allows_only_jobs_without_possible_dispatch(db_session):
    tenant = Organization(name=f"startup gate {uuid4()}")
    db_session.add(tenant)
    db_session.flush()

    make_job(db_session, tenant.id, BrokerJobState.ACCEPTED)
    make_job(db_session, tenant.id, BrokerJobState.QUEUED)
    make_job(db_session, tenant.id, BrokerJobState.SUCCEEDED)

    report = inspect_broker_startup_recovery(db_session)
    assert report.ready is True
    assert report.jobs_checked == 3
    assert report.blocked_jobs == ()


@pytest.mark.parametrize(
    "state",
    [
        BrokerJobState.STARTING,
        BrokerJobState.RUNNING,
        BrokerJobState.TERMINATING,
        BrokerJobState.INDETERMINATE,
    ],
)
def test_startup_gate_blocks_uncertain_execution_states(db_session, state):
    tenant = Organization(name=f"startup gate {uuid4()}")
    db_session.add(tenant)
    db_session.flush()
    job = make_job(db_session, tenant.id, state)

    report = inspect_broker_startup_recovery(db_session)
    assert report.ready is False
    assert len(report.blocked_jobs) == 1
    assert report.blocked_jobs[0].tenant_id == str(tenant.id)
    assert report.blocked_jobs[0].job_id == str(job.id)
    assert report.blocked_jobs[0].reason == "job_state_requires_recovery"

    with pytest.raises(BrokerStartupRecoveryGateError, match="require recovery review"):
        require_broker_startup_ready(db_session)


def test_startup_gate_blocks_queued_job_with_dispatch_intent(db_session):
    tenant = Organization(name=f"startup gate {uuid4()}")
    db_session.add(tenant)
    db_session.flush()
    job = make_job(db_session, tenant.id, BrokerJobState.QUEUED)
    db_session.add(
        BrokerJobEvent(
            tenant_id=tenant.id,
            job_id=job.id,
            sequence=1,
            event_key=uuid4(),
            event_type="dispatch_intent_recorded",
            job_revision=1,
            launch_attempt_id=uuid4(),
        )
    )
    db_session.flush()

    report = inspect_broker_startup_recovery(db_session)
    assert report.ready is False
    assert len(report.blocked_jobs) == 1
    assert report.blocked_jobs[0].reason == "queued_job_has_dispatch_intent"
    assert report.blocked_jobs[0].state == BrokerJobState.QUEUED.value


@pytest.mark.parametrize(
    "state",
    [
        BrokerJobState.SUCCEEDED,
        BrokerJobState.FAILED,
        BrokerJobState.TIMED_OUT,
        BrokerJobState.TERMINATED,
    ],
)
def test_startup_gate_blocks_terminal_dispatch_without_external_reconciliation(
    db_session, state
):
    tenant = Organization(name=f"startup gate terminal {uuid4()}")
    db_session.add(tenant)
    db_session.flush()
    job = make_job(db_session, tenant.id, state)
    db_session.add(
        BrokerJobEvent(
            tenant_id=tenant.id,
            job_id=job.id,
            sequence=1,
            event_key=uuid4(),
            event_type="dispatch_intent_recorded",
            job_revision=1,
            launch_attempt_id=uuid4(),
        )
    )
    db_session.flush()

    report = inspect_broker_startup_recovery(db_session)
    assert report.ready is False
    assert len(report.blocked_jobs) == 1
    assert (
        report.blocked_jobs[0].reason
        == "dispatch_intent_requires_external_reconciliation"
    )


def test_startup_gate_is_read_only(db_session):
    tenant = Organization(name=f"startup gate {uuid4()}")
    db_session.add(tenant)
    db_session.flush()
    job = make_job(db_session, tenant.id, BrokerJobState.RUNNING)

    report = inspect_broker_startup_recovery(db_session)
    assert report.ready is False
    db_session.refresh(job)
    assert job.state == BrokerJobState.RUNNING.value
    assert job.revision == 0
