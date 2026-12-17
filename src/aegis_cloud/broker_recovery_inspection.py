"""Read-only CLI for inspecting why broker admission startup is blocked."""

from __future__ import annotations

import json
import sys
from typing import Any

from sqlalchemy.orm import sessionmaker

from aegis_cloud.broker_startup_recovery_gate import (
    BrokerStartupRecoveryReport,
    inspect_broker_startup_recovery,
)


def broker_recovery_report_payload(
    report: BrokerStartupRecoveryReport,
) -> dict[str, Any]:
    """Convert the read-only recovery gate report to stable JSON-safe fields."""
    return {
        "ready": report.ready,
        "jobs_checked": report.jobs_checked,
        "blocked_jobs": [
            {
                "tenant_id": str(item.tenant_id),
                "job_id": str(item.job_id),
                "state": item.state,
                "reason": item.reason,
            }
            for item in report.blocked_jobs
        ],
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
        payload = broker_recovery_report_payload(report)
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
