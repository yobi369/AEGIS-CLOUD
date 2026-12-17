"""Reusable conformance checks for future sandbox runtime adapters.

This module intentionally has no provider implementation. Integrators can call
assert_sandbox_adapter_conformance from their provider-specific integration
suite with a real adapter connected to an isolated test environment.
"""

from collections.abc import Callable

from aegis_cloud.sandbox_runtime import (
    SandboxJobSpec,
    SandboxJobStatus,
    SandboxRuntimeAdapter,
    require_high_assurance_capabilities,
    validate_job_observation,
    validate_job_result,
)


async def assert_sandbox_adapter_conformance(
    adapter: SandboxRuntimeAdapter,
    spec_factory: Callable[[], SandboxJobSpec],
) -> None:
    """Exercise admission, per-job identity, observation, result, and destruction.

    Provider exceptions and contract violations deliberately propagate. A
    provider must not turn an uncertain outcome into a passing result.
    """
    capabilities = await adapter.capabilities()
    require_high_assurance_capabilities(capabilities)

    first = await adapter.create_job(spec_factory())
    second = await adapter.create_job(spec_factory())
    assert first.job_id != second.job_id, "each request must receive a fresh job ID"
    assert first.provider_job_ref != second.provider_job_ref, (
        "each request must receive a distinct provider job reference"
    )

    for handle in (first, second):
        observation = await adapter.get_job(handle)
        validate_job_observation(handle, observation)
        assert observation.status not in {
            SandboxJobStatus.INDETERMINATE,
            SandboxJobStatus.TERMINATING,
        }, "provider must expose a determinate state before result collection"

        termination = await adapter.terminate_job(handle)
        validate_job_observation(handle, termination)
        assert termination.status == SandboxJobStatus.TERMINATED
        assert termination.termination_confirmed, (
            "provider must positively confirm destruction"
        )

        result = await adapter.collect_result(handle)
        validate_job_result(handle, result)
        assert result.status == SandboxJobStatus.TERMINATED
        assert result.termination_confirmed
