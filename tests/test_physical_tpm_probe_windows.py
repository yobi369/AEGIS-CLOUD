from __future__ import annotations

import importlib.util
from pathlib import Path
from types import SimpleNamespace

MODULE_PATH = (
    Path(__file__).parents[1] / "scripts" / "physical_tpm_probe_windows.py"
)
SPEC = importlib.util.spec_from_file_location("physical_tpm_probe_windows", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def test_refuses_non_windows_host(monkeypatch) -> None:
    monkeypatch.setattr(MODULE.platform, "system", lambda: "Linux")
    report = MODULE.collect_report()
    assert report["result"] == "NOT_VALIDATED"
    assert report["error"] == "windows_host_required"
    assert report["provider_enabled"] is False


def test_reports_missing_powershell(monkeypatch) -> None:
    monkeypatch.setattr(MODULE.platform, "system", lambda: "Windows")
    monkeypatch.setattr(MODULE.shutil, "which", lambda _name: None)
    report = MODULE.collect_report()
    assert report["result"] == "NOT_VALIDATED"
    assert report["error"] == "powershell_not_found"


def test_collects_read_only_tpm_status(monkeypatch) -> None:
    calls = []
    monkeypatch.setattr(MODULE.platform, "system", lambda: "Windows")
    monkeypatch.setattr(
        MODULE.shutil,
        "which",
        lambda name: "C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe",
    )

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return SimpleNamespace(
            returncode=0,
            stdout=(
                b'{"TpmPresent":true,"TpmReady":true,'
                b'"ManufacturerIdTxt":"IFX","ManufacturerVersion":"7.2"}'
            ),
            stderr=b"",
        )

    monkeypatch.setattr(MODULE.subprocess, "run", fake_run)
    report = MODULE.collect_report()

    assert report["result"] == "READ_ONLY_PROBES_PASSED"
    assert report["provider_enabled"] is False
    assert report["attestation_profile_enabled"] is False
    assert report["tpm_status"]["TpmPresent"] is True
    assert report["tpm_status"]["ManufacturerIdTxt"] == "IFX"
    assert len(calls) == 1
    assert calls[0][1]["shell"] is False
    assert "-NoProfile" in calls[0][0]
    assert "Get-Tpm" in calls[0][0][-1]


def test_reports_absent_tpm_as_failed(monkeypatch) -> None:
    monkeypatch.setattr(MODULE.platform, "system", lambda: "Windows")
    monkeypatch.setattr(MODULE.shutil, "which", lambda _name: "powershell.exe")
    monkeypatch.setattr(
        MODULE.subprocess,
        "run",
        lambda *_args, **_kwargs: SimpleNamespace(
            returncode=0, stdout=b'{"TpmPresent":false}', stderr=b""
        ),
    )
    report = MODULE.collect_report()
    assert report["result"] == "READ_ONLY_PROBES_FAILED"
    assert report["tpm_status"]["TpmPresent"] is False
