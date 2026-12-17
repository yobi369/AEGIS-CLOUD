"""Tests for the read-only Linux host evidence collector."""

import hashlib
from pathlib import Path

from aegis_cloud.host_preflight import evaluate_host_preflight
from aegis_cloud.linux_host_probe import (
    HostProbeConfig,
    HostProbePaths,
    collect_linux_host_snapshot,
)


def _write(path: Path, content: str = "fixture") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="ascii")
    return path


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_probe_collects_digest_and_resource_evidence_without_commands(tmp_path):
    root = tmp_path
    firecracker = _write(root / "bin/firecracker", "firecracker-pinned")
    jailer = _write(root / "bin/jailer", "jailer-pinned")
    guest = _write(root / "images/guest", "guest-pinned")
    paths = HostProbePaths(
        kvm_device=_write(root / "dev/kvm"),
        tap_device=_write(root / "dev/net/tun"),
        cgroup_controllers=_write(root / "sys/fs/cgroup/cgroup.controllers", "cpu memory"),
        cgroup_cpu_max=_write(root / "sys/fs/cgroup/cpu.max", "200000 100000"),
        cgroup_memory_max=_write(root / "sys/fs/cgroup/memory.max", str(4 * 1024**3)),
        cgroup_memory_current=_write(root / "sys/fs/cgroup/memory.current", str(1024**3)),
        seccomp_actions=_write(root / "proc/sys/kernel/seccomp/actions_avail", "kill_process"),
        network_namespace=_write(root / "proc/self/ns/net"),
        meminfo=_write(root / "proc/meminfo", "MemAvailable: 8388608 kB\n"),
        capacity_path=root,
        firecracker_binary=firecracker,
        jailer_binary=jailer,
    )
    config = HostProbeConfig(
        host_ref="test-host",
        firecracker_sha256=_digest(firecracker),
        jailer_sha256=_digest(jailer),
        guest_artifacts=((guest, _digest(guest)),),
        paths=paths,
    )

    snapshot = collect_linux_host_snapshot(config, clock_offset_ms=25)

    assert snapshot.host_ref == "test-host"
    assert snapshot.firecracker_binary_verified is True
    assert snapshot.jailer_binary_verified is True
    assert snapshot.guest_artifacts_verified is True
    assert snapshot.cgroup_v2_available is True
    assert snapshot.seccomp_available is True
    assert snapshot.network_namespace_available is True
    assert snapshot.tap_device_support_available is True
    assert snapshot.available_cpu_millis <= 2000
    assert snapshot.available_memory_mb == 3072
    assert snapshot.clock_offset_ms == 25
    assert snapshot.seccomp_profile_verified is False
    assert snapshot.network_egress_policy_verified is False
    assert snapshot.artifact_store_read_only is False
    assert snapshot.teardown_policy_verified is False

    report = evaluate_host_preflight(snapshot)
    assert report.eligible is False
    failed_checks = {check.name for check in report.checks if not check.passed}
    assert failed_checks == {
        "seccomp",
        "network_isolation",
        "guest_artifacts",
        "teardown_policy",
    }


def test_probe_fails_closed_for_digest_mismatch_and_missing_guest_artifacts(tmp_path):
    binary = _write(tmp_path / "firecracker", "untrusted")
    jailer = _write(tmp_path / "jailer", "untrusted")
    paths = HostProbePaths(
        kvm_device=tmp_path / "missing-kvm",
        tap_device=tmp_path / "missing-tap",
        firecracker_binary=binary,
        jailer_binary=jailer,
        meminfo=_write(tmp_path / "meminfo", "MemAvailable: 0 kB\n"),
        capacity_path=tmp_path,
    )
    config = HostProbeConfig(
        host_ref="untrusted-host",
        firecracker_sha256="0" * 64,
        jailer_sha256="0" * 64,
        guest_artifacts=(),
        paths=paths,
    )

    snapshot = collect_linux_host_snapshot(config, clock_offset_ms=0)

    assert snapshot.firecracker_binary_verified is False
    assert snapshot.jailer_binary_verified is False
    assert snapshot.guest_artifacts_verified is False
    assert snapshot.kvm_device_present is False
    assert snapshot.tap_device_support_available is False
