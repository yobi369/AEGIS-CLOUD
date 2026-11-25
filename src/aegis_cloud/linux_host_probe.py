"""Read-only Linux host evidence collection for Firecracker admission.

The probe performs filesystem reads and metadata queries only. It never launches
commands, changes permissions, creates namespaces/devices/cgroups, or starts a VMM.
Its output is diagnostic evidence, not host attestation or proof of enforcement.
"""

from __future__ import annotations

import hashlib
import os
import platform
import shutil
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from aegis_cloud.host_preflight import HostPreflightSnapshot


@dataclass(frozen=True)
class HostProbePaths:
    """Filesystem locations used by the probe; injectable for deterministic tests."""

    kvm_device: Path = Path("/dev/kvm")
    tap_device: Path = Path("/dev/net/tun")
    cgroup_controllers: Path = Path("/sys/fs/cgroup/cgroup.controllers")
    cgroup_cpu_max: Path = Path("/sys/fs/cgroup/cpu.max")
    cgroup_memory_max: Path = Path("/sys/fs/cgroup/memory.max")
    cgroup_memory_current: Path = Path("/sys/fs/cgroup/memory.current")
    seccomp_actions: Path = Path("/proc/sys/kernel/seccomp/actions_avail")
    network_namespace: Path = Path("/proc/self/ns/net")
    meminfo: Path = Path("/proc/meminfo")
    capacity_path: Path = Path("/")
    firecracker_binary: Path = Path("/usr/bin/firecracker")
    jailer_binary: Path = Path("/usr/bin/jailer")


@dataclass(frozen=True)
class HostProbeConfig:
    """Pinned inputs required to identify trusted runtime and guest artifacts."""

    host_ref: str
    firecracker_sha256: str
    jailer_sha256: str
    guest_artifacts: tuple[tuple[Path, str], ...]
    paths: HostProbePaths = HostProbePaths()


def _valid_sha256(value: str) -> bool:
    return len(value) == 64 and all(char in "0123456789abcdef" for char in value)


def _matches_digest(path: Path, expected: str) -> bool:
    if not _valid_sha256(expected) or not path.is_file():
        return False
    digest = hashlib.sha256()
    try:
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError:
        return False
    return digest.hexdigest() == expected


def _read_int(path: Path) -> int | None:
    try:
        value = path.read_text(encoding="ascii").strip()
        return int(value) if value.isdigit() else None
    except (OSError, UnicodeError):
        return None


def _memory_available_mb(path: Path) -> int:
    try:
        for line in path.read_text(encoding="ascii").splitlines():
            if line.startswith("MemAvailable:"):
                return max(0, int(line.split()[1]) // 1024)
    except (OSError, UnicodeError, ValueError, IndexError):
        pass
    return 0


def _cpu_capacity_millis(cpu_max: Path) -> int:
    try:
        quota, period = cpu_max.read_text(encoding="ascii").split()
        if quota == "max":
            return max(0, len(os.sched_getaffinity(0)) * 1000)
        quota_millis = max(0, int(quota) * 1000 // int(period))
        return min(len(os.sched_getaffinity(0)) * 1000, quota_millis)
    except (OSError, AttributeError, ValueError, ZeroDivisionError):
        return max(0, (os.cpu_count() or 1) * 1000)


def _memory_cgroup_available_mb(memory_max: Path, memory_current: Path) -> int | None:
    try:
        limit_text = memory_max.read_text(encoding="ascii").strip()
        if limit_text == "max":
            return None
        limit = int(limit_text)
        current = int(memory_current.read_text(encoding="ascii").strip())
        return max(0, (limit - current) // (1024 * 1024))
    except (OSError, UnicodeError, ValueError):
        return None


def collect_linux_host_snapshot(
    config: HostProbeConfig,
    *,
    clock_offset_ms: int,
) -> HostPreflightSnapshot:
    """Collect a bounded, read-only host snapshot.

    clock_offset_ms must come from a separately trusted time-synchronization
    observer. The probe does not infer synchronization from the local clock.
    """
    paths = config.paths
    linux_host = platform.system() == "Linux"
    kvm_present = paths.kvm_device.exists()
    kvm_accessible = kvm_present and os.access(paths.kvm_device, os.R_OK | os.W_OK)
    firecracker_verified = _matches_digest(
        paths.firecracker_binary, config.firecracker_sha256
    )
    jailer_verified = _matches_digest(paths.jailer_binary, config.jailer_sha256)
    guest_verified = bool(config.guest_artifacts) and all(
        _matches_digest(path, digest) for path, digest in config.guest_artifacts
    )
    cgroup_v2 = paths.cgroup_controllers.is_file()
    memory_available = _memory_available_mb(paths.meminfo)
    cgroup_memory = _memory_cgroup_available_mb(
        paths.cgroup_memory_max, paths.cgroup_memory_current
    )
    if cgroup_memory is not None:
        memory_available = min(memory_available, cgroup_memory)
    try:
        disk_available = max(0, shutil.disk_usage(paths.capacity_path).free // (1024 * 1024))
    except OSError:
        disk_available = 0

    return HostPreflightSnapshot(
        host_ref=config.host_ref,
        observed_at=datetime.now(UTC),
        linux_host=linux_host,
        kvm_device_present=kvm_present,
        kvm_device_accessible=kvm_accessible,
        firecracker_binary_verified=firecracker_verified,
        jailer_binary_verified=jailer_verified,
        runtime_identity_unprivileged=getattr(os, "geteuid", lambda: 0)() != 0,
        cgroup_v2_available=cgroup_v2,
        seccomp_available=paths.seccomp_actions.is_file(),
        network_namespace_available=paths.network_namespace.exists(),
        tap_device_support_available=(
            paths.tap_device.exists()
            and os.access(paths.tap_device, os.R_OK | os.W_OK)
        ),
        guest_artifacts_verified=guest_verified,
        clock_offset_ms=clock_offset_ms,
        available_cpu_millis=_cpu_capacity_millis(paths.cgroup_cpu_max),
        available_memory_mb=memory_available,
        available_disk_mb=disk_available,
    )
