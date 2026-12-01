"""Tests for read-only broker recovery report serialization."""

from uuid import uuid4

from aegis_cloud.broker_recovery_inspection import broker_recovery_report_payload
from aegis_cloud.broker_startup_recovery_gate import (
    BrokerStartupRecoveryBlock,
    BrokerStartupRecoveryReport,
)


def test_recovery_inspection_payload_is_stable_and_json_safe():
    tenant_id, job_id = uuid4(), uuid4()
    report = BrokerStartupRecoveryReport(
        ready=False,
        jobs_checked=4,
        blocked_jobs=(
            BrokerStartupRecoveryBlock(
                tenant_id=str(tenant_id),
                job_id=str(job_id),
                state="indeterminate",
                reason="job_state_requires_recovery",
            ),
        ),
    )
    payload = broker_recovery_report_payload(report)
    assert payload == {
        "ready": False,
        "jobs_checked": 4,
        "blocked_jobs": [
            {
                "tenant_id": str(tenant_id),
                "job_id": str(job_id),
                "state": "indeterminate",
                "reason": "job_state_requires_recovery",
            }
        ],
    }


def test_recovery_inspection_payload_reports_ready_when_no_jobs_block():
    report = BrokerStartupRecoveryReport(
        ready=True,
        jobs_checked=2,
        blocked_jobs=(),
    )
    assert broker_recovery_report_payload(report) == {
        "ready": True,
        "jobs_checked": 2,
        "blocked_jobs": [],
    }
