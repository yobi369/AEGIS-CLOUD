"""Self-tests for the reusable sandbox adapter conformance harness."""

import asyncio
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from sandbox_conformance import assert_sandbox_adapter_conformance

from aegis_cloud.sandbox_runtime import (
    SandboxIsolationClass,
    SandboxJobHandle,
    SandboxJobObservation,
    SandboxJobResult,
    SandboxJobSpec,
    SandboxJobStatus,
    SandboxRuntimeCapabilities,
)


def _spec():
    return SandboxJobSpec(
        tenant_id=uuid4(),
        request_id=uuid4(),
        action="agent.revoke",
        target_ref=uuid4(),
        policy_version="conformance-test-v1",
        image_digest="sha256:" + ("b" * 64),
        timeout_seconds=30,
        cpu_millis=500,
        memory_mb=256,
        disk_mb=128,
        network_egress="deny",
    )


class _InMemoryContractFixture:
    """Test-only protocol fixture; it provides no security isolation."""

    def __init__(self):
        self.created = []

    async def capabilities(self):
        return SandboxRuntimeCapabilities(
            provider="test-only-fixture",
            isolation_class=SandboxIsolationClass.FIRECRACKER_MICROVM,
            per_job_instance=True,
            default_deny_egress=True,
            credential_isolation=True,
            enforced_resource_limits=True,
            termination_confirmation=True,
            artifact_quarantine=True,
            supported_actions=("agent.revoke",),
        )

    async def create_job(self, spec):
        handle = SandboxJobHandle(
            job_id=uuid4(),
            provider_job_ref=f"test-job-{len(self.created) + 1}",
        )
        self.created.append(handle)
        return handle

    async def get_job(self, handle):
        now = datetime.now(UTC)
        return SandboxJobObservation(
            job_id=handle.job_id,
            status=SandboxJobStatus.RUNNING,
            started_at=now - timedelta(seconds=1),
            observed_at=now,
        )

    async def terminate_job(self, handle):
        now = datetime.now(UTC)
        return SandboxJobObservation(
            job_id=handle.job_id,
            status=SandboxJobStatus.TERMINATED,
            started_at=now - timedelta(seconds=2),
            finished_at=now - timedelta(seconds=1),
            observed_at=now,
            termination_confirmed=True,
        )

    async def collect_result(self, handle):
        return SandboxJobResult(
            job_id=handle.job_id,
            status=SandboxJobStatus.TERMINATED,
            termination_confirmed=True,
        )


def test_reusable_conformance_harness_accepts_test_fixture():
    fixture = _InMemoryContractFixture()

    asyncio.run(assert_sandbox_adapter_conformance(fixture, _spec))

    assert len(fixture.created) == 2
    assert fixture.created[0].job_id != fixture.created[1].job_id
