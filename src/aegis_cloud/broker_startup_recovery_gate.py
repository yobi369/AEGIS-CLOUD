"""Fail-closed startup gate for uncertain durable broker jobs.

The gate reads PostgreSQL state only. It never probes, kills, adopts, launches,
or cleans up host resources and never changes a job state.
"""
from uuid import UUID

from pydantic import BaseModel, ConfigDict
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from aegis_cloud.broker_job_event_model import BrokerJobEvent
from aegis_cloud.broker_job_persistence_model import BrokerJob
from aegis_cloud.broker_job_state import BrokerJobState


_UNCERTAIN_STATES = (
    BrokerJobState.STARTING.value,
    BrokerJobState.RUNNING.value,
    BrokerJobState.TERMINATING.value,
    BrokerJobState.INDETERMINATE.value,
)


class BrokerStartupRecoveryBlock(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    """One durable job that prevents the admission service from starting."""

    tenant_id: UUID
    job_id: UUID
    state: str
    reason: str


class BrokerStartupRecoveryReport(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    """Read-only startup assessment; ready is true only when no uncertainty exists."""

    ready: bool
    jobs_checked: int
    blocked_jobs: tuple[BrokerStartupRecoveryBlock, ...]


class BrokerStartupRecoveryGateError(RuntimeError):
    """Raised when broker admission cannot safely start before recovery."""


def inspect_broker_startup_recovery(session: Session) -> BrokerStartupRecoveryReport:
    """Inspect all durable jobs and fail closed on in-flight/ambiguous dispatches.

    A queued job is safe only when no dispatch-intent event exists. The state
    transition and intent append are transactionally coupled by the job store;
    finding a queued job with an intent therefore indicates legacy/corrupt or
    otherwise inconsistent state and blocks startup. The service does not try
    to repair it automatically.
    """
    jobs_checked = session.scalar(select(func.count()).select_from(BrokerJob)) or 0
    blocked: dict[tuple[UUID, UUID], BrokerStartupRecoveryBlock] = {}

    uncertain_rows = session.execute(
        select(BrokerJob.tenant_id, BrokerJob.id, BrokerJob.state).where(
            BrokerJob.state.in_(_UNCERTAIN_STATES)
        )
    ).all()
    for tenant_id, job_id, state in uncertain_rows:
        blocked[(tenant_id, job_id)] = BrokerStartupRecoveryBlock(
            tenant_id=tenant_id,
            job_id=job_id,
            state=state,
            reason="job_state_requires_recovery",
        )

    jobs_with_dispatch_intent = session.execute(
        select(BrokerJob.tenant_id, BrokerJob.id, BrokerJob.state)
        .join(
            BrokerJobEvent,
            (BrokerJobEvent.tenant_id == BrokerJob.tenant_id)
            & (BrokerJobEvent.job_id == BrokerJob.id),
        )
        .where(BrokerJobEvent.event_type == "dispatch_intent_recorded")
    ).all()
    for tenant_id, job_id, state in jobs_with_dispatch_intent:
        reason = (
            "queued_job_has_dispatch_intent"
            if state == BrokerJobState.QUEUED.value
            else "dispatch_intent_requires_external_reconciliation"
        )
        blocked[(tenant_id, job_id)] = BrokerStartupRecoveryBlock(
            tenant_id=tenant_id,
            job_id=job_id,
            state=state,
            reason=reason,
        )

    ordered = tuple(
        blocked[key]
        for key in sorted(blocked, key=lambda item: (str(item[0]), str(item[1])))
    )
    return BrokerStartupRecoveryReport(
        ready=not ordered,
        jobs_checked=int(jobs_checked),
        blocked_jobs=ordered,
    )


def require_broker_startup_ready(session: Session) -> BrokerStartupRecoveryReport:
    """Refuse broker admission while any job has an unresolved execution boundary."""
    report = inspect_broker_startup_recovery(session)
    if not report.ready:
        raise BrokerStartupRecoveryGateError(
            f"broker startup blocked: {len(report.blocked_jobs)} jobs require recovery review"
        )
    return report
