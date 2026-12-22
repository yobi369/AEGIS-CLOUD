#!/usr/bin/env python3
"""Read-only physical TPM 2.0 probe; never provisions keys or enables a provider."""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import shutil
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

PROBES = ("algorithms", "properties-fixed", "pcrs")
MAX_OUTPUT_BYTES = 1_000_000


def _digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def collect_report(tcti: str, *, timeout: int = 15) -> dict[str, Any]:
    """Run only TPM2_GetCapability-backed read-only probes over an explicit device TCTI."""
    report: dict[str, Any] = {
        "schema_version": 1,
        "created_at": datetime.now(UTC).isoformat(),
        "host_platform": platform.platform(),
        "transport": tcti,
        "classification": "PHYSICAL_TPM_READ_ONLY_PROBE",
        "result": "NOT_VALIDATED",
        "provider_enabled": False,
        "attestation_profile_enabled": False,
        "probes": [],
        "limitations": [
            "Capability discovery is not proof of hardware key non-exportability.",
            "This report does not validate AK provenance, Qualified Name provisioning, "
            "quote/certify signatures, or PCR event-log policy.",
            "The TPM provider remains disabled regardless of probe outcome.",
        ],
    }

    if not tcti.startswith("device:"):
        report["probes"].append(
            {"name": "transport", "ok": False, "error": "physical_device_tcti_required"}
        )
        return report

    device_path = tcti.removeprefix("device:")
    if not device_path.startswith("/") or not Path(device_path).exists():
        report["probes"].append(
            {"name": "transport", "ok": False, "error": "device_path_not_present"}
        )
        return report

    executable = shutil.which("tpm2_getcap")
    if executable is None:
        report["probes"].append(
            {"name": "tooling", "ok": False, "error": "tpm2_getcap_not_found"}
        )
        return report

    for capability in PROBES:
        command = [executable, "-T", tcti, capability]
        started = time.monotonic()
        try:
            completed = subprocess.run(
                command,
                check=False,
                capture_output=True,
                timeout=timeout,
                shell=False,
            )
            stdout = completed.stdout[:MAX_OUTPUT_BYTES]
            stderr = completed.stderr[:MAX_OUTPUT_BYTES]
            ok = completed.returncode == 0 and len(completed.stdout) <= MAX_OUTPUT_BYTES
            item: dict[str, Any] = {
                "name": capability,
                "ok": ok,
                "return_code": completed.returncode,
                "duration_ms": round((time.monotonic() - started) * 1000),
                "stdout_sha256": _digest(stdout),
                "stderr_sha256": _digest(stderr),
                "output_truncated": (
                    len(completed.stdout) > MAX_OUTPUT_BYTES
                    or len(completed.stderr) > MAX_OUTPUT_BYTES
                ),
            }
            if not ok:
                item["error"] = "probe_failed_or_output_limit_exceeded"
        except subprocess.TimeoutExpired:
            item = {
                "name": capability,
                "ok": False,
                "duration_ms": round((time.monotonic() - started) * 1000),
                "error": "probe_timeout",
            }
        except OSError:
            item = {
                "name": capability,
                "ok": False,
                "duration_ms": round((time.monotonic() - started) * 1000),
                "error": "probe_execution_failed",
            }
        report["probes"].append(item)

    report["result"] = (
        "READ_ONLY_PROBES_PASSED"
        if all(item.get("ok") for item in report["probes"])
        and len(report["probes"]) == len(PROBES)
        else "READ_ONLY_PROBES_FAILED"
    )
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--tcti",
        default="device:/dev/tpmrm0",
        help="Explicit Linux TPM device TCTI (default: device:/dev/tpmrm0).",
    )
    parser.add_argument("--timeout", type=int, default=15, choices=range(1, 61))
    parser.add_argument("--output", type=Path, default=Path("tpm-physical-probe.json"))
    args = parser.parse_args()

    report = collect_report(args.tcti, timeout=args.timeout)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if report["result"] == "READ_ONLY_PROBES_PASSED" else 2


if __name__ == "__main__":
    sys.exit(main())
