"""Tests for read-only Firecracker host preflight evaluation."""

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from aegis_cloud.host_preflight import (
    HostPreflightSnapshot,
    evaluate_host_preflight,
)


def _snapshot(**overrides):
    values = {
        "host_ref": "host-test-01",
        "observed_at": datetime.now(UTC),
        "linux_host": True,
        "kvm_device_present": True,
        "kvm_device_accessible": True,
        "firecracker_binary_verified": True,
        "jailer_binary_verified": True,
        "runtime_identity_unprivileged": True,
        "cgroup_v2_available": True,
        "seccomp_available": True,
        "network_namespace_available": True,
        "tap_device_support_available": True,
        "guest_artifacts_verified": True,
        "seccomp_profile_verified": True,
        "network_egress_policy_verified": True,
        "artifact_store_read_only": True,
        "teardown_policy_verified": True,
        "clock_offset_ms": 80,
        "available_cpu_millis": 4000,
        "available_memory_mb": 8192,
        "available_disk_mb": 20_000,
    }
    values.update(overrides)
    return HostPreflightSnapshot(**values)


def test_complete_host_snapshot_is_eligible():
    report = evaluate_host_preflight(_snapshot())

    assert report.eligible is True
    assert all(check.passed for check in report.checks)
    assert report.host_ref == "host-test-01"


@pytest.mark.parametrize(
    ("field", "value", "check_name"),
    [
        ("linux_host", False, "linux_host"),
        ("kvm_device_present", False, "kvm_device"),
        ("kvm_device_accessible", False, "kvm_device"),
        ("firecracker_binary_verified", False, "firecracker"),
        ("jailer_binary_verified", False, "jailer"),
        ("runtime_identity_unprivileged", False, "runtime_identity"),
        ("cgroup_v2_available", False, "cgroup_v2"),
        ("seccomp_available", False, "seccomp"),
        ("seccomp_profile_verified", False, "seccomp"),
        ("network_namespace_available", False, "network_isolation"),
        ("tap_device_support_available", False, "network_isolation"),
        ("network_egress_policy_verified", False, "network_isolation"),
        ("guest_artifacts_verified", False, "guest_artifacts"),
        ("artifact_store_read_only", False, "guest_artifacts"),
        ("teardown_policy_verified", False, "teardown_policy"),
        ("clock_offset_ms", 501, "clock"),
        ("available_cpu_millis", 999, "cpu_capacity"),
        ("available_memory_mb", 1023, "memory_capacity"),
        ("available_disk_mb", 2047, "disk_capacity"),
    ],
)
def test_missing_or_insufficient_requirement_blocks_admission(
    field, value, check_name
):
    report = evaluate_host_preflight(_snapshot(**{field: value}))
    checks = {check.name: check for check in report.checks}

    assert report.eligible is False
    assert checks[check_name].passed is False


def test_preflight_rejects_naive_observation_timestamp():
    with pytest.raises(ValidationError, match="timezone-aware"):
        _snapshot(observed_at=datetime.now())


def test_preflight_thresholds_can_be_tightened():
    report = evaluate_host_preflight(
        _snapshot(),
        minimum_cpu_millis=5000,
        minimum_memory_mb=16_384,
        minimum_disk_mb=30_000,
    )

    assert report.eligible is False
    failed = {check.name for check in report.checks if not check.passed}
    assert failed == {"cpu_capacity", "memory_capacity", "disk_capacity"}


def test_report_and_checks_are_immutable():
    report = evaluate_host_preflight(_snapshot())

    with pytest.raises(ValidationError):
        report.eligible = False
    with pytest.raises(ValidationError):
        report.checks[0].passed = False


@pytest.mark.parametrize(
    ("argument", "value"),
    [
        ("minimum_cpu_millis", -1),
        ("minimum_memory_mb", -1),
        ("minimum_disk_mb", -1),
        ("maximum_clock_offset_ms", -1),
        ("maximum_clock_offset_ms", 60_001),
        ("minimum_cpu_millis", True),
    ],
)
def test_preflight_rejects_invalid_admission_thresholds(argument, value):
    with pytest.raises(ValueError, match="must be an integer"):
        evaluate_host_preflight(_snapshot(), **{argument: value})
