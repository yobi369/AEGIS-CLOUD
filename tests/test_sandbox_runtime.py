"""Tests for provider-neutral sandbox runtime contracts."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from pydantic import ValidationError

from aegis_cloud.sandbox_runtime import (
    SandboxCapabilityError,
    SandboxContractViolation,
    SandboxIsolationClass,
    SandboxJobHandle,
    SandboxJobObservation,
    SandboxJobResult,
    SandboxJobSpec,
    SandboxJobStatus,
    SandboxRuntimeCapabilities,
    require_high_assurance_capabilities,
    validate_job_observation,
    validate_job_result,
)


def _capabilities(**overrides):
    values = {
        "provider": "test-provider",
        "isolation_class": SandboxIsolationClass.FIRECRACKER_MICROVM,
        "per_job_instance": True,
        "default_deny_egress": True,
        "credential_isolation": True,
        "enforced_resource_limits": True,
        "termination_confirmation": True,
        "artifact_quarantine": True,
        "supported_actions": ("agent.revoke",),
    }
    values.update(overrides)
    return SandboxRuntimeCapabilities(**values)


def _job_spec(**overrides):
    values = {
        "tenant_id": uuid4(),
        "request_id": uuid4(),
        "action": "agent.revoke",
        "target_ref": uuid4(),
        "policy_version": "response-policy-v1",
        "image_digest": "sha256:" + ("a" * 64),
        "timeout_seconds": 120,
        "cpu_millis": 1000,
        "memory_mb": 512,
        "disk_mb": 256,
        "network_egress": "deny",
    }
    values.update(overrides)
    return values


def test_high_assurance_capabilities_are_accepted():
    require_high_assurance_capabilities(_capabilities())


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("per_job_instance", False),
        ("default_deny_egress", False),
        ("credential_isolation", False),
        ("enforced_resource_limits", False),
        ("termination_confirmation", False),
        ("artifact_quarantine", False),
        ("supported_actions", ()),
    ],
)
def test_missing_required_capability_is_rejected(field, value):
    with pytest.raises(SandboxCapabilityError):
        require_high_assurance_capabilities(_capabilities(**{field: value}))


def test_shared_kernel_container_is_not_high_assurance():
    capabilities = _capabilities(
        isolation_class=SandboxIsolationClass.CONTAINER_SHARED_KERNEL
    )

    with pytest.raises(SandboxCapabilityError, match="high_assurance_isolation"):
        require_high_assurance_capabilities(capabilities)


def test_job_spec_accepts_bounded_typed_action():
    spec = SandboxJobSpec(**_job_spec())

    assert spec.action == "agent.revoke"
    assert spec.network_egress == "deny"
    assert spec.timeout_seconds == 120


@pytest.mark.parametrize(
    "override",
    [
        {"action": "shell.execute"},
        {"network_egress": "allow"},
        {"timeout_seconds": 0},
        {"timeout_seconds": 601},
        {"cpu_millis": 5000},
        {"memory_mb": 64},
        {"disk_mb": 8192},
        {"image_digest": "latest"},
        {"command": "whoami"},
        {"environment": {"AWS_SECRET_ACCESS_KEY": "not-allowed"}},
    ],
)
def test_job_spec_rejects_unsafe_or_unbounded_fields(override):
    with pytest.raises(ValidationError):
        SandboxJobSpec(**_job_spec(**override))


def test_contract_models_are_immutable():
    spec = SandboxJobSpec(**_job_spec())

    with pytest.raises(ValidationError):
        spec.network_egress = "allow"


def _handle():
    return SandboxJobHandle(job_id=uuid4(), provider_job_ref="opaque-test-ref")


def test_observation_accepts_consistent_terminal_lifecycle():
    handle = _handle()
    started = datetime.now(UTC)
    finished = started + timedelta(seconds=3)
    observation = SandboxJobObservation(
        job_id=handle.job_id,
        status=SandboxJobStatus.SUCCEEDED,
        started_at=started,
        finished_at=finished,
        observed_at=finished + timedelta(seconds=1),
    )

    validate_job_observation(handle, observation)


def test_observation_rejects_handle_substitution():
    handle = _handle()
    observation = SandboxJobObservation(
        job_id=uuid4(),
        status=SandboxJobStatus.RUNNING,
        observed_at=datetime.now(UTC),
    )

    with pytest.raises(SandboxContractViolation, match="does not match"):
        validate_job_observation(handle, observation)


def test_observation_rejects_naive_timestamps():
    handle = _handle()
    observation = SandboxJobObservation(
        job_id=handle.job_id,
        status=SandboxJobStatus.RUNNING,
        observed_at=datetime.now(),
    )

    with pytest.raises(SandboxContractViolation, match="timezone-aware"):
        validate_job_observation(handle, observation)


def test_observation_rejects_unconfirmed_termination():
    handle = _handle()
    started = datetime.now(UTC)
    finished = started + timedelta(seconds=1)
    observation = SandboxJobObservation(
        job_id=handle.job_id,
        status=SandboxJobStatus.TERMINATED,
        started_at=started,
        finished_at=finished,
        observed_at=finished,
        termination_confirmed=False,
    )

    with pytest.raises(SandboxContractViolation, match="destruction confirmation"):
        validate_job_observation(handle, observation)


def test_result_rejects_non_terminal_state():
    handle = _handle()
    result = SandboxJobResult(
        job_id=handle.job_id,
        status=SandboxJobStatus.RUNNING,
    )

    with pytest.raises(SandboxContractViolation, match="terminal"):
        validate_job_result(handle, result)


def test_result_rejects_handle_substitution():
    handle = _handle()
    result = SandboxJobResult(
        job_id=uuid4(),
        status=SandboxJobStatus.SUCCEEDED,
    )

    with pytest.raises(SandboxContractViolation, match="does not match"):
        validate_job_result(handle, result)


def test_result_rejects_unconfirmed_termination():
    handle = _handle()
    result = SandboxJobResult(
        job_id=handle.job_id,
        status=SandboxJobStatus.TERMINATED,
        termination_confirmed=False,
    )

    with pytest.raises(SandboxContractViolation, match="destruction confirmation"):
        validate_job_result(handle, result)



def test_running_observation_requires_started_at():
    handle = _handle()
    observation = SandboxJobObservation(
        job_id=handle.job_id,
        status=SandboxJobStatus.RUNNING,
        observed_at=datetime.now(UTC),
    )

    with pytest.raises(SandboxContractViolation, match="requires started_at"):
        validate_job_observation(handle, observation)


def test_queued_observation_rejects_start_timestamp():
    handle = _handle()
    now = datetime.now(UTC)
    observation = SandboxJobObservation(
        job_id=handle.job_id,
        status=SandboxJobStatus.QUEUED,
        started_at=now,
        observed_at=now,
    )

    with pytest.raises(SandboxContractViolation, match="queued state"):
        validate_job_observation(handle, observation)


def test_non_terminal_observation_rejects_finished_timestamp():
    handle = _handle()
    now = datetime.now(UTC)
    observation = SandboxJobObservation(
        job_id=handle.job_id,
        status=SandboxJobStatus.RUNNING,
        started_at=now - timedelta(seconds=1),
        finished_at=now,
        observed_at=now,
    )

    with pytest.raises(SandboxContractViolation, match="non-terminal"):
        validate_job_observation(handle, observation)
