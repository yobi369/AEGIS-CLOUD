"""Integration tests for Linux evidence collection and admission evaluation."""

import hashlib
from pathlib import Path

from aegis_cloud.linux_host_admission import evaluate_linux_host_admission
from aegis_cloud.linux_host_probe import HostProbeConfig, HostProbePaths


def _write(path: Path, content: str = "fixture") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="ascii")
    return path


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _config(root: Path, *, complete: bool) -> HostProbeConfig:
    firecracker = _write(root / "bin/firecracker", "firecracker-pinned")
    jailer = _write(root / "bin/jailer", "jailer-pinned")
    guest = _write(root / "images/guest", "guest-pinned")
    paths = HostProbePaths(
        kvm_device=(
            _write(root / "dev/kvm") if complete else root / "missing-kvm"
        ),
        tap_device=(
            _write(root / "dev/net/tun") if complete else root / "missing-tap"
        ),
        cgroup_controllers=(
            _write(root / "sys/fs/cgroup/cgroup.controllers", "cpu memory")
            if complete else root / "missing-cgroup"
        ),
        cgroup_cpu_max=_write(root / "sys/fs/cgroup/cpu.max", "400000 100000"),
        cgroup_memory_max=_write(
            root / "sys/fs/cgroup/memory.max", str(8 * 1024**3)
        ),
        cgroup_memory_current=_write(
            root / "sys/fs/cgroup/memory.current", str(1024**3)
        ),
        seccomp_actions=(
            _write(root / "proc/sys/kernel/seccomp/actions_avail", "kill_process")
            if complete else root / "missing-seccomp"
        ),
        network_namespace=(
            _write(root / "proc/self/ns/net") if complete else root / "missing-netns"
        ),
        meminfo=_write(root / "proc/meminfo", "MemAvailable: 16777216 kB\n"),
        capacity_path=root,
        firecracker_binary=firecracker,
        jailer_binary=jailer,
    )
    return HostProbeConfig(
        host_ref="integration-host",
        firecracker_sha256=_digest(firecracker),
        jailer_sha256=_digest(jailer),
        guest_artifacts=((guest, _digest(guest)),),
        paths=paths,
    )


def test_integrated_admission_stays_closed_without_policy_evidence(tmp_path):
    report = evaluate_linux_host_admission(
        _config(tmp_path, complete=True),
        clock_offset_ms=20,
        minimum_disk_mb=0,
    )

    assert report.host_ref == "integration-host"
    assert report.eligible is False
    failed = {check.name for check in report.checks if not check.passed}
    assert failed == {
        "seccomp",
        "network_isolation",
        "guest_artifacts",
        "teardown_policy",
    }


def test_integrated_admission_fails_closed_when_host_controls_are_missing(tmp_path):
    report = evaluate_linux_host_admission(
        _config(tmp_path, complete=False),
        clock_offset_ms=20,
        minimum_disk_mb=0,
    )

    failed = {check.name for check in report.checks if not check.passed}
    assert report.eligible is False
    assert {"kvm_device", "cgroup_v2", "seccomp", "network_isolation"} <= failed


def test_integrated_admission_fails_when_runtime_artifact_digest_is_wrong(tmp_path):
    config = _config(tmp_path, complete=True)
    config = HostProbeConfig(
        host_ref=config.host_ref,
        firecracker_sha256="0" * 64,
        jailer_sha256=config.jailer_sha256,
        guest_artifacts=config.guest_artifacts,
        paths=config.paths,
    )

    report = evaluate_linux_host_admission(
        config, clock_offset_ms=20, minimum_disk_mb=0
    )

    assert report.eligible is False
    assert any(
        check.name == "firecracker" and not check.passed for check in report.checks
    )
