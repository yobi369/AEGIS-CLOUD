#!/usr/bin/env python3
"""Read-only Windows TPM status probe; never provisions keys or changes TPM state."""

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

MAX_OUTPUT_BYTES = 65_536
POWERSHELL_COMMAND = (
    "$ErrorActionPreference = 'Stop'; "
    "$tpm = Get-Tpm; "
    "$tpm | Select-Object TpmPresent,TpmReady,ManufacturerId,"
    "ManufacturerIdTxt,ManufacturerVersion,ManagedAuthLevel,"
    "OwnerClearDisabled,AutoProvisioning,LockedOut | "
    "ConvertTo-Json -Compress"
)
SAFE_FIELDS = (
    "TpmPresent",
    "TpmReady",
    "ManufacturerId",
    "ManufacturerIdTxt",
    "ManufacturerVersion",
    "ManagedAuthLevel",
    "OwnerClearDisabled",
    "AutoProvisioning",
    "LockedOut",
)


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def collect_report(*, timeout: int = 15) -> dict[str, Any]:
    """Query Windows Get-Tpm status without changing TPM configuration."""
    report: dict[str, Any] = {
        "schema_version": 1,
        "created_at": datetime.now(UTC).isoformat(),
        "host_platform": platform.platform(),
        "transport": "windows-tpm-management-provider",
        "classification": "PHYSICAL_TPM_READ_ONLY_STATUS_PROBE",
        "result": "NOT_VALIDATED",
        "provider_enabled": False,
        "attestation_profile_enabled": False,
        "tpm_status": {},
        "limitations": [
            "Get-Tpm status is not proof of hardware key non-exportability.",
            "This probe does not validate AK provenance, Qualified Name, "
            "quote/certify signatures, or PCR event-log policy.",
            "The TPM provider remains disabled regardless of probe outcome.",
        ],
    }

    if platform.system() != "Windows":
        report["error"] = "windows_host_required"
        return report

    executable = shutil.which("powershell.exe") or shutil.which("pwsh")
    if executable is None:
        report["error"] = "powershell_not_found"
        return report

    started = time.monotonic()
    try:
        completed = subprocess.run(
            [
                executable,
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                POWERSHELL_COMMAND,
            ],
            check=False,
            capture_output=True,
            timeout=timeout,
            shell=False,
        )
    except subprocess.TimeoutExpired:
        report["error"] = "probe_timeout"
        report["duration_ms"] = round((time.monotonic() - started) * 1000)
        return report
    except OSError:
        report["error"] = "probe_execution_failed"
        report["duration_ms"] = round((time.monotonic() - started) * 1000)
        return report

    report["duration_ms"] = round((time.monotonic() - started) * 1000)
    report["command_return_code"] = completed.returncode
    report["stdout_sha256"] = _sha256(completed.stdout[:MAX_OUTPUT_BYTES])
    report["stderr_sha256"] = _sha256(completed.stderr[:MAX_OUTPUT_BYTES])

    if (
        completed.returncode != 0
        or len(completed.stdout) > MAX_OUTPUT_BYTES
        or len(completed.stderr) > MAX_OUTPUT_BYTES
    ):
        report["error"] = "probe_failed_or_output_limit_exceeded"
        return report

    try:
        parsed = json.loads(completed.stdout.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        report["error"] = "invalid_powershell_json"
        return report

    if not isinstance(parsed, dict) or not isinstance(parsed.get("TpmPresent"), bool):
        report["error"] = "unexpected_tpm_status_shape"
        return report

    report["tpm_status"] = {
        key: parsed[key] for key in SAFE_FIELDS if key in parsed
    }
    report["result"] = (
        "READ_ONLY_PROBES_PASSED"
        if parsed["TpmPresent"]
        else "READ_ONLY_PROBES_FAILED"
    )
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--timeout", type=int, default=15, choices=range(1, 61))
    parser.add_argument(
        "--output", type=Path, default=Path("tpm-windows-probe.json")
    )
    args = parser.parse_args()

    report = collect_report(timeout=args.timeout)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if report["result"] == "READ_ONLY_PROBES_PASSED" else 2


if __name__ == "__main__":
    sys.exit(main())
