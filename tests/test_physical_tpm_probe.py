from __future__ import annotations

import importlib.util
from pathlib import Path
from types import SimpleNamespace

MODULE_PATH = Path(__file__).parents[1] / "scripts" / "physical_tpm_probe.py"
SPEC = importlib.util.spec_from_file_location("physical_tpm_probe", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def test_refuses_simulator_transport() -> None:
    report = MODULE.collect_report("swtpm:host=127.0.0.1,port=2321")
    assert report["result"] == "NOT_VALIDATED"
    assert report["provider_enabled"] is False
    assert report["probes"][0]["error"] == "physical_device_tcti_required"


def test_refuses_missing_device(monkeypatch) -> None:
    monkeypatch.setattr(MODULE.Path, "exists", lambda _self: False)
    report = MODULE.collect_report("device:/dev/tpmrm0")
    assert report["result"] == "NOT_VALIDATED"
    assert report["probes"][0]["error"] == "device_path_not_present"


def test_runs_only_read_only_capability_probes(monkeypatch, tmp_path) -> None:
    calls = []
    monkeypatch.setattr(MODULE.Path, "exists", lambda _self: True)
    monkeypatch.setattr(MODULE.shutil, "which", lambda _name: "/usr/bin/tpm2_getcap")

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return SimpleNamespace(returncode=0, stdout=b"ok", stderr=b"")

    monkeypatch.setattr(MODULE.subprocess, "run", fake_run)
    report = MODULE.collect_report("device:/dev/tpmrm0")

    assert report["result"] == "READ_ONLY_PROBES_PASSED"
    assert report["provider_enabled"] is False
    assert [call[0][-1] for call in calls] == list(MODULE.PROBES)
    assert all(call[1]["shell"] is False for call in calls)
    assert all(call[0][1] == "-T" for call in calls)
