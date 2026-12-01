"""Read-only CLI for inspecting why broker admission startup is blocked."""

from __future__ import annotations

import json
import sys
from typing import Any
from uuid import UUID

from sqlalchemy.orm import sessionmaker

from aegis_cloud.broker_startup_recovery_gate import (
    BrokerStartupRecoveryReport,
    inspect_broker_startup_recovery,
)
from aegis_cloud.sql_broker_recovery_evidence_store import SqlBrokerRecoveryEvidenceStore


def broker_recovery_report_payload(
    report: BrokerStartupRecoveryReport,
    evidence_store: Any | None = None,
) -> dict[str, Any]:
    """Convert the read-only gate report and evidence-chain checks to JSON."""
    evidence_integrity = []
    if evidence_store is not None:
        for item in report.blocked_jobs:
            try:
                verification = evidence_store.verify(
                    tenant_id=UUID(item.tenant_id),
                    job_id=UUID(item.job_id),
                )
                evidence_integrity.append(
                    {
                        "tenant_id": item.tenant_id,
                        "job_id": item.job_id,
                        "status": (
                            "invalid"
                            if not verification.valid
                            else "empty" if verification.records_checked == 0 else "valid"
                        ),
                        "records_checked": verification.records_checked,
                        "broken_sequence": verification.broken_sequence,
                        "reason": verification.reason,
                    }
                )
            except Exception:
                # Keep the job blocked and make verification failure explicit;
                # never interpret unavailable evidence as an empty valid chain.
                evidence_integrity.append(
                    {
                        "tenant_id": item.tenant_id,
                        "job_id": item.job_id,
                        "status": "unavailable",
                        "records_checked": 0,
                        "broken_sequence": None,
                        "reason": "verification_unavailable",
                    }
                )

    return {
        "ready": report.ready,
        "jobs_checked": report.jobs_checked,
        "blocked_jobs": [
            {
                "tenant_id": item.tenant_id,
                "job_id": item.job_id,
                "state": item.state,
                "reason": item.reason,
            }
            for item in report.blocked_jobs
        ],
        "evidence_integrity": evidence_integrity,
    }


def main() -> None:
    """Inspect PostgreSQL broker state without mutating jobs or probing hosts."""
    from aegis_cloud.config import get_settings
    from aegis_cloud.db import build_engine

    engine = None
    exit_code = 1
    try:
        settings = get_settings()
        engine = build_engine(settings.database_url)
        factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
        with factory() as session:
            report = inspect_broker_startup_recovery(session)
            evidence_store = SqlBrokerRecoveryEvidenceStore(session)
            payload = broker_recovery_report_payload(report, evidence_store)
        exit_code = 0 if report.ready else 2
    except Exception:
        payload = {
            "ready": False,
            "error": "broker_recovery_inspection_failed",
        }
    finally:
        if engine is not None:
            engine.dispose()

    sys.stdout.write(json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n")
    raise SystemExit(exit_code)


if __name__ == "__main__":
    main()
