"""Composition of read-only Linux evidence collection and admission evaluation.

This function is diagnostic only. It does not start a runtime or authorize a
production action; a report marked eligible means only that supplied observations
meet configured thresholds.
"""

from aegis_cloud.host_preflight import HostPreflightReport, evaluate_host_preflight
from aegis_cloud.linux_host_probe import HostProbeConfig, collect_linux_host_snapshot


def evaluate_linux_host_admission(
    config: HostProbeConfig,
    *,
    clock_offset_ms: int,
    minimum_cpu_millis: int = 1000,
    minimum_memory_mb: int = 1024,
    minimum_disk_mb: int = 2048,
    maximum_clock_offset_ms: int = 500,
) -> HostPreflightReport:
    """Collect a read-only Linux snapshot and evaluate its reported prerequisites."""
    snapshot = collect_linux_host_snapshot(config, clock_offset_ms=clock_offset_ms)
    return evaluate_host_preflight(
        snapshot,
        minimum_cpu_millis=minimum_cpu_millis,
        minimum_memory_mb=minimum_memory_mb,
        minimum_disk_mb=minimum_disk_mb,
        maximum_clock_offset_ms=maximum_clock_offset_ms,
    )
