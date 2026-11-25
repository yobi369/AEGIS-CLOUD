"""Provider-neutral sandbox contracts; no provider or execution backend is implemented."""

from datetime import datetime
from enum import StrEnum
from typing import Literal, Protocol
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class SandboxIsolationClass(StrEnum):
    """Declared isolation class; declarations require independent verification."""

    FIRECRACKER_MICROVM = "firecracker_microvm"
    MANAGED_HIGH_ASSURANCE = "managed_high_assurance"
    CONTAINER_SHARED_KERNEL = "container_shared_kernel"


class SandboxJobStatus(StrEnum):
    """Normalized lifecycle states shared by all provider adapters."""

    QUEUED = "queued"
    STARTING = "starting"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    TERMINATING = "terminating"
    TERMINATED = "terminated"
    INDETERMINATE = "indeterminate"


class SandboxRuntimeCapabilities(BaseModel):
    """Provider-declared controls; never treat declarations as proof of enforcement."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: str = Field(min_length=1, max_length=80)
    isolation_class: SandboxIsolationClass
    per_job_instance: bool
    default_deny_egress: bool
    credential_isolation: bool
    enforced_resource_limits: bool
    termination_confirmation: bool
    artifact_quarantine: bool
    supported_actions: tuple[Literal["agent.revoke"], ...]


class SandboxJobSpec(BaseModel):
    """Bounded typed request; intentionally contains no commands, URLs, or secrets."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tenant_id: UUID
    request_id: UUID
    action: Literal["agent.revoke"]
    target_ref: UUID
    policy_version: str = Field(min_length=1, max_length=80)
    image_digest: str = Field(pattern=r"^sha256:[a-f0-9]{64}$")
    timeout_seconds: int = Field(ge=1, le=600)
    cpu_millis: int = Field(ge=100, le=4000)
    memory_mb: int = Field(ge=128, le=8192)
    disk_mb: int = Field(ge=64, le=4096)
    network_egress: Literal["deny"] = "deny"


class SandboxJobHandle(BaseModel):
    """Opaque provider reference; contains no provider credentials."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    job_id: UUID
    provider_job_ref: str = Field(min_length=1, max_length=256)


class SandboxJobObservation(BaseModel):
    """Normalized state observation from an adapter."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    job_id: UUID
    status: SandboxJobStatus
    observed_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None
    termination_confirmed: bool = False


class SandboxArtifactRef(BaseModel):
    """Quarantined artifact metadata; no fetch URL or inline content is exposed."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    artifact_id: UUID
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    size_bytes: int = Field(ge=0, le=10_485_760)
    media_type: str = Field(min_length=1, max_length=120)


class SandboxJobResult(BaseModel):
    """Untrusted job outcome plus artifact references, not a verified conclusion."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    job_id: UUID
    status: SandboxJobStatus
    exit_code: int | None = Field(default=None, ge=-255, le=255)
    artifacts: tuple[SandboxArtifactRef, ...] = ()
    termination_confirmed: bool = False


class SandboxRuntimeError(RuntimeError):
    """Base error for sandbox adapter contract failures."""


class SandboxCapabilityError(SandboxRuntimeError):
    """Raised when a provider cannot satisfy the required assurance profile."""


def require_high_assurance_capabilities(
    capabilities: SandboxRuntimeCapabilities,
) -> None:
    """Reject adapters that do not declare every mandatory high-assurance control.

    This is admission-time policy validation, not independent evidence that a
    provider actually enforces the declared controls.
    """
    failures: list[str] = []
    if capabilities.isolation_class not in {
        SandboxIsolationClass.FIRECRACKER_MICROVM,
        SandboxIsolationClass.MANAGED_HIGH_ASSURANCE,
    }:
        failures.append("high_assurance_isolation")
    required_flags = {
        "per_job_instance": capabilities.per_job_instance,
        "default_deny_egress": capabilities.default_deny_egress,
        "credential_isolation": capabilities.credential_isolation,
        "enforced_resource_limits": capabilities.enforced_resource_limits,
        "termination_confirmation": capabilities.termination_confirmation,
        "artifact_quarantine": capabilities.artifact_quarantine,
    }
    failures.extend(name for name, enabled in required_flags.items() if not enabled)
    if "agent.revoke" not in capabilities.supported_actions:
        failures.append("action_agent_revoke")
    if failures:
        raise SandboxCapabilityError(
            "Sandbox provider does not meet required capabilities: "
            + ", ".join(failures)
        )


class SandboxRuntimeAdapter(Protocol):
    """Async lifecycle contract implemented by a separately reviewed provider."""

    async def capabilities(self) -> SandboxRuntimeCapabilities:
        """Return provider-declared controls and supported typed actions."""

    async def create_job(self, spec: SandboxJobSpec) -> SandboxJobHandle:
        """Admit a fresh disposable job or raise without returning a handle."""

    async def get_job(self, handle: SandboxJobHandle) -> SandboxJobObservation:
        """Return normalized lifecycle state for an existing job."""

    async def collect_result(self, handle: SandboxJobHandle) -> SandboxJobResult:
        """Return bounded, quarantined artifact references and untrusted outcome."""

    async def terminate_job(self, handle: SandboxJobHandle) -> SandboxJobObservation:
        """Terminate a job and report whether destruction was confirmed."""



class SandboxContractViolation(SandboxRuntimeError):
    """Raised when an adapter returns data that violates the lifecycle contract."""


def validate_job_observation(
    handle: SandboxJobHandle,
    observation: SandboxJobObservation,
) -> None:
    """Validate adapter identity, timestamp ordering, and terminal-state evidence."""
    if observation.job_id != handle.job_id:
        raise SandboxContractViolation("Observation job ID does not match handle")

    timestamps = {
        "observed_at": observation.observed_at,
        "started_at": observation.started_at,
        "finished_at": observation.finished_at,
    }
    for name, value in timestamps.items():
        if value is not None and (
            value.tzinfo is None or value.utcoffset() is None
        ):
            raise SandboxContractViolation(f"{name} must be timezone-aware")

    terminal = {
        SandboxJobStatus.SUCCEEDED,
        SandboxJobStatus.FAILED,
        SandboxJobStatus.TIMED_OUT,
        SandboxJobStatus.TERMINATED,
    }
    active = {SandboxJobStatus.STARTING, SandboxJobStatus.RUNNING}
    if observation.status == SandboxJobStatus.QUEUED and (
        observation.started_at is not None or observation.finished_at is not None
    ):
        raise SandboxContractViolation("queued state cannot have start or finish timestamps")
    if observation.status in active and observation.started_at is None:
        raise SandboxContractViolation("starting or running state requires started_at")
    if observation.status in terminal and observation.started_at is None:
        raise SandboxContractViolation("terminal state requires started_at")
    if observation.status in terminal and observation.finished_at is None:
        raise SandboxContractViolation("terminal state requires finished_at")
    if observation.status not in terminal and observation.finished_at is not None:
        raise SandboxContractViolation("non-terminal state cannot have finished_at")
    if (
        observation.started_at is not None
        and observation.started_at > observation.observed_at
    ):
        raise SandboxContractViolation("started_at cannot follow observed_at")
    if observation.finished_at is not None:
        if observation.finished_at < observation.started_at:
            raise SandboxContractViolation("finished_at cannot precede started_at")
        if observation.finished_at > observation.observed_at:
            raise SandboxContractViolation("finished_at cannot follow observed_at")
    if (
        observation.status == SandboxJobStatus.TERMINATED
        and not observation.termination_confirmed
    ):
        raise SandboxContractViolation("terminated state requires destruction confirmation")
    if (
        observation.termination_confirmed
        and observation.status != SandboxJobStatus.TERMINATED
    ):
        raise SandboxContractViolation(
            "destruction confirmation is valid only for terminated state"
        )


def validate_job_result(
    handle: SandboxJobHandle,
    result: SandboxJobResult,
) -> None:
    """Reject mismatched, non-terminal, or oversized adapter result envelopes."""
    if result.job_id != handle.job_id:
        raise SandboxContractViolation("Result job ID does not match handle")
    terminal = {
        SandboxJobStatus.SUCCEEDED,
        SandboxJobStatus.FAILED,
        SandboxJobStatus.TIMED_OUT,
        SandboxJobStatus.TERMINATED,
    }
    if result.status not in terminal:
        raise SandboxContractViolation("Result must describe a terminal job state")
    if (
        result.status == SandboxJobStatus.TERMINATED
        and not result.termination_confirmed
    ):
        raise SandboxContractViolation("terminated result requires destruction confirmation")
    if result.termination_confirmed and result.status != SandboxJobStatus.TERMINATED:
        raise SandboxContractViolation(
            "destruction confirmation is valid only for terminated result"
        )
    if len(result.artifacts) > 10:
        raise SandboxContractViolation("result exceeds artifact count limit")
    artifact_ids = [artifact.artifact_id for artifact in result.artifacts]
    if len(artifact_ids) != len(set(artifact_ids)):
        raise SandboxContractViolation("result contains duplicate artifact IDs")
    if sum(artifact.size_bytes for artifact in result.artifacts) > 26_214_400:
        raise SandboxContractViolation("result exceeds aggregate artifact size limit")
