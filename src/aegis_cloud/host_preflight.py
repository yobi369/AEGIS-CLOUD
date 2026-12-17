"""Read-only, provider-neutral host admission evidence for high-assurance runtimes.

This module evaluates supplied observations only. It does not probe or mutate the host,
launch processes, create namespaces, or claim that controls are independently enforced.
"""

from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator


class HostPreflightSnapshot(BaseModel):
    """A point-in-time snapshot collected by a separately reviewed host probe."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    host_ref: str = Field(min_length=1, max_length=128)
    observed_at: datetime
    linux_host: bool
    kvm_device_present: bool
    kvm_device_accessible: bool
    firecracker_binary_verified: bool
    jailer_binary_verified: bool
    runtime_identity_unprivileged: bool
    cgroup_v2_available: bool
    seccomp_available: bool
    network_namespace_available: bool
    tap_device_support_available: bool
    guest_artifacts_verified: bool
    seccomp_profile_verified: bool = False
    network_egress_policy_verified: bool = False
    artifact_store_read_only: bool = False
    teardown_policy_verified: bool = False
    clock_offset_ms: int = Field(ge=-60_000, le=60_000)
    available_cpu_millis: int = Field(ge=0, le=1_000_000)
    available_memory_mb: int = Field(ge=0, le=1_048_576)
    available_disk_mb: int = Field(ge=0, le=10_485_760)

    @field_validator("observed_at")
    @classmethod
    def observed_at_must_be_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("observed_at must be timezone-aware")
        return value


class HostPreflightCheck(BaseModel):
    """One deterministic admission check with a safe, non-secret explanation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(min_length=1, max_length=80)
    passed: bool
    detail: str = Field(min_length=1, max_length=240)


class HostPreflightReport(BaseModel):
    """Admission result; eligible means reported prerequisites passed, not attestation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    host_ref: str
    evaluated_at: datetime
    eligible: bool
    checks: tuple[HostPreflightCheck, ...]


def evaluate_host_preflight(
    snapshot: HostPreflightSnapshot,
    *,
    minimum_cpu_millis: int = 1000,
    minimum_memory_mb: int = 1024,
    minimum_disk_mb: int = 2048,
    maximum_clock_offset_ms: int = 500,
) -> HostPreflightReport:
    """Evaluate host prerequisites without performing privileged operations.

    Values are observations supplied by the caller. A production probe must collect
    them from the host and provide independent evidence; caller-supplied booleans
    alone are not proof of enforcement.
    """
    bounded_thresholds = (
        ("minimum_cpu_millis", minimum_cpu_millis, 0, 1_000_000),
        ("minimum_memory_mb", minimum_memory_mb, 0, 1_048_576),
        ("minimum_disk_mb", minimum_disk_mb, 0, 10_485_760),
        ("maximum_clock_offset_ms", maximum_clock_offset_ms, 0, 60_000),
    )
    for name, value, lower, upper in bounded_thresholds:
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or not lower <= value <= upper
        ):
            raise ValueError(f"{name} must be an integer between {lower} and {upper}")

    checks = (
        HostPreflightCheck(
            name="linux_host",
            passed=snapshot.linux_host,
            detail="Linux host is required." if not snapshot.linux_host else "Linux host reported.",
        ),
        HostPreflightCheck(
            name="kvm_device",
            passed=snapshot.kvm_device_present and snapshot.kvm_device_accessible,
            detail=(
                "KVM device must exist and be accessible to the runtime."
                if not (snapshot.kvm_device_present and snapshot.kvm_device_accessible)
                else "KVM device presence and accessibility reported."
            ),
        ),
        HostPreflightCheck(
            name="firecracker",
            passed=snapshot.firecracker_binary_verified,
            detail=(
                "Verified Firecracker binary is required."
                if not snapshot.firecracker_binary_verified
                else "Firecracker binary verification reported."
            ),
        ),
        HostPreflightCheck(
            name="jailer",
            passed=snapshot.jailer_binary_verified,
            detail=(
                "Verified jailer binary is required."
                if not snapshot.jailer_binary_verified
                else "Jailer binary verification reported."
            ),
        ),
        HostPreflightCheck(
            name="runtime_identity",
            passed=snapshot.runtime_identity_unprivileged,
            detail=(
                "Runtime must use a dedicated unprivileged identity."
                if not snapshot.runtime_identity_unprivileged
                else "Unprivileged runtime identity reported."
            ),
        ),
        HostPreflightCheck(
            name="cgroup_v2",
            passed=snapshot.cgroup_v2_available,
            detail=(
                "Writable, controlled cgroup v2 support is required."
                if not snapshot.cgroup_v2_available
                else "cgroup v2 support reported."
            ),
        ),
        HostPreflightCheck(
            name="seccomp",
            passed=snapshot.seccomp_available and snapshot.seccomp_profile_verified,
            detail=(
                "Kernel seccomp support and the pinned runtime profile must both be verified."
                if not (
                    snapshot.seccomp_available and snapshot.seccomp_profile_verified
                )
                else "Kernel seccomp support and runtime profile verification reported."
            ),
        ),
        HostPreflightCheck(
            name="network_isolation",
            passed=(
                snapshot.network_namespace_available
                and snapshot.tap_device_support_available
                and snapshot.network_egress_policy_verified
            ),
            detail=(
                "Network namespace, TAP support, and verified deny-egress policy are required."
                if not (
                    snapshot.network_namespace_available
                    and snapshot.tap_device_support_available
                    and snapshot.network_egress_policy_verified
                )
                else "Network namespace, TAP, and deny-egress policy verification reported."
            ),
        ),
        HostPreflightCheck(
            name="guest_artifacts",
            passed=(
                snapshot.guest_artifacts_verified and snapshot.artifact_store_read_only
            ),
            detail=(
                "Guest artifacts must pass digest verification and reside on read-only storage."
                if not (
                    snapshot.guest_artifacts_verified and snapshot.artifact_store_read_only
                )
                else "Guest artifact digests and read-only storage verification reported."
            ),
        ),
        HostPreflightCheck(
            name="teardown_policy",
            passed=snapshot.teardown_policy_verified,
            detail=(
                "A verified teardown and residual-resource cleanup policy is required."
                if not snapshot.teardown_policy_verified
                else "Teardown and residual-resource cleanup policy verification reported."
            ),
        ),
        HostPreflightCheck(
            name="clock",
            passed=abs(snapshot.clock_offset_ms) <= maximum_clock_offset_ms,
            detail=(
                "Host clock offset exceeds the configured admission bound."
                if abs(snapshot.clock_offset_ms) > maximum_clock_offset_ms
                else "Host clock offset is within the configured bound."
            ),
        ),
        HostPreflightCheck(
            name="cpu_capacity",
            passed=snapshot.available_cpu_millis >= minimum_cpu_millis,
            detail=(
                "Available CPU capacity is below the admission minimum."
                if snapshot.available_cpu_millis < minimum_cpu_millis
                else "Available CPU capacity meets the admission minimum."
            ),
        ),
        HostPreflightCheck(
            name="memory_capacity",
            passed=snapshot.available_memory_mb >= minimum_memory_mb,
            detail=(
                "Available memory is below the admission minimum."
                if snapshot.available_memory_mb < minimum_memory_mb
                else "Available memory meets the admission minimum."
            ),
        ),
        HostPreflightCheck(
            name="disk_capacity",
            passed=snapshot.available_disk_mb >= minimum_disk_mb,
            detail=(
                "Available disk is below the admission minimum."
                if snapshot.available_disk_mb < minimum_disk_mb
                else "Available disk meets the admission minimum."
            ),
        ),
    )
    return HostPreflightReport(
        host_ref=snapshot.host_ref,
        evaluated_at=datetime.now(UTC),
        eligible=all(check.passed for check in checks),
        checks=checks,
    )
