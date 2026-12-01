"""Tests for read-only broker recovery report and evidence inspection."""

from uuid import uuid4

from aegis_cloud.broker_recovery_inspection import broker_recovery_report_payload
from aegis_cloud.broker_startup_recovery_gate import (
    BrokerStartupRecoveryBlock,
    BrokerStartupRecoveryReport,
)
from aegis_cloud.sql_broker_recovery_evidence_store import RecoveryEvidenceVerification


def make_report(tenant_id=None, job_id=None):
    tenant_id = tenant_id or uuid4()
    job_id = job_id or uuid4()
    return BrokerStartupRecoveryReport(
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
    ), tenant_id, job_id


def test_recovery_inspection_payload_is_stable_and_json_safe():
    report, tenant_id, job_id = make_report()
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
        "evidence_integrity": [],
    }


def test_recovery_inspection_reports_valid_evidence_chain_for_exact_job():
    report, tenant_id, job_id = make_report()

    class Verifier:
        def __init__(self):
            self.scope = None

        def verify(self, *, tenant_id, job_id):
            self.scope = (tenant_id, job_id)
            return RecoveryEvidenceVerification(
                valid=True,
                tenant_id=tenant_id,
                job_id=job_id,
                records_checked=3,
                terminal_hash="a" * 64,
            )

    verifier = Verifier()
    payload = broker_recovery_report_payload(report, verifier)
    assert verifier.scope == (tenant_id, job_id)
    assert payload["evidence_integrity"] == [
        {
            "tenant_id": str(tenant_id),
            "job_id": str(job_id),
            "status": "valid",
            "records_checked": 3,
            "broken_sequence": None,
            "reason": None,
        }
    ]


def test_recovery_inspection_surfaces_invalid_chain_without_unblocking_job():
    report, tenant_id, job_id = make_report()

    class Verifier:
        def verify(self, *, tenant_id, job_id):
            return RecoveryEvidenceVerification(
                valid=False,
                tenant_id=tenant_id,
                job_id=job_id,
                records_checked=2,
                broken_sequence=3,
                reason="record_hash_mismatch",
                terminal_hash="b" * 64,
            )

    payload = broker_recovery_report_payload(report, Verifier())
    assert payload["ready"] is False
    assert payload["evidence_integrity"][0]["status"] == "invalid"
    assert payload["evidence_integrity"][0]["broken_sequence"] == 3
    assert payload["evidence_integrity"][0]["reason"] == "record_hash_mismatch"


def test_recovery_inspection_marks_unavailable_verification_not_valid():
    report, tenant_id, job_id = make_report()

    class UnavailableVerifier:
        def verify(self, *, tenant_id, job_id):
            raise RuntimeError("database unavailable")

    payload = broker_recovery_report_payload(report, UnavailableVerifier())
    assert payload["evidence_integrity"] == [
        {
            "tenant_id": str(tenant_id),
            "job_id": str(job_id),
            "status": "unavailable",
            "records_checked": 0,
            "broken_sequence": None,
            "reason": "verification_unavailable",
        }
    ]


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
        "evidence_integrity": [],
    }


def test_recovery_inspection_marks_empty_chain_as_no_evidence():
    report, tenant_id, job_id = make_report()

    class EmptyVerifier:
        def verify(self, *, tenant_id, job_id):
            return RecoveryEvidenceVerification(
                valid=True,
                tenant_id=tenant_id,
                job_id=job_id,
                records_checked=0,
                terminal_hash="0" * 64,
            )

    payload = broker_recovery_report_payload(report, EmptyVerifier())
    assert payload["evidence_integrity"][0]["status"] == "empty"
    assert payload["evidence_integrity"][0]["records_checked"] == 0
