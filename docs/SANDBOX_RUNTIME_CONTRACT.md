# Sandbox runtime adapter contract

**Status:** Contract and policy validation implemented; no runtime provider exists.

## Purpose

The contract defines the typed boundary between the AEGIS CLOUD control plane and a future disposable sandbox provider. It does not create a VM, container, network namespace, or external job. There is deliberately no fake or local provider implementation.

The architecture decision and required trust controls are recorded in [ADR 0001](decisions/0001-disposable-sandbox-runtime.md).

## Contract surface

`aegis_cloud.sandbox_runtime` defines:

- `SandboxRuntimeAdapter`: asynchronous provider lifecycle protocol.
- `SandboxRuntimeCapabilities`: provider-declared isolation and enforcement capabilities.
- `SandboxJobSpec`: immutable, bounded, typed job request.
- `SandboxJobHandle`: opaque job reference without credentials.
- `SandboxJobObservation`: normalized lifecycle state.
- `SandboxJobResult` and `SandboxArtifactRef`: untrusted outcome and quarantined artifact metadata.
- `require_high_assurance_capabilities`: admission policy rejecting providers that do not declare the required controls.
- `validate_job_observation` and `validate_job_result`: consumer-side checks for handle binding, timezone-aware lifecycle timestamps, state/timestamp consistency, terminal-state evidence, confirmed destruction, and bounded artifact metadata.
- `tests/sandbox_conformance.py`: reusable async conformance harness for provider-specific integration suites. It checks declared admission controls, distinct per-job identities, normalized observations, terminal result metadata, and positive destruction confirmation. Its in-repository fixture is test-only and is not a sandbox provider.

## Admission policy

A high-assurance adapter must declare:

- Firecracker microVM isolation or a separately reviewed managed high-assurance isolation class.
- A fresh instance per job.
- Default-deny network egress.
- Credential separation.
- Enforced CPU, memory, disk, and time limits.
- Confirmable termination/destruction.
- Artifact quarantine.
- Support for the typed `agent.revoke` validation action.

A shared-kernel container is rejected by the high-assurance admission policy. It may be useful for trusted local development, but it is not treated as an equivalent boundary for hostile workloads.

Capability declarations are assertions from the adapter, not proof. Before onboarding a provider, AEGIS must independently verify the controls through configuration review, integration tests, adversarial network tests, isolation tests, host/provider evidence, and security review.

## Request constraints

The job specification accepts only the typed `agent.revoke` action and a target UUID. It contains no command, script, URL, environment variable map, credential, database session, cloud SDK configuration, or arbitrary payload.

The request pins an image by SHA-256 digest and bounds wall-clock time, CPU, memory, and disk. Network egress is fixed to `deny`; the current contract does not support exceptions.

## Lifecycle responsibilities

1. Query provider capabilities and reject a provider that fails the required assurance profile.
2. Submit a validated, tenant-scoped job with a unique request ID.
3. Poll normalized state using the opaque job handle.
4. Collect only bounded artifact references and untrusted outcome metadata.
5. Terminate the job and require confirmed destruction.
6. Independently verify artifacts and expected outcome before accepting any validation result.

The protocol alone does not implement retries, persistence, scheduling, audit integration, provider authentication, artifact retrieval, or independent verification. Those responsibilities belong to later reviewed control-plane and adapter implementations.

## Failure semantics

Provider errors, missing observations, timeouts, audit failures, uncertain termination, and unverifiable artifacts must result in failed or indeterminate status. They must never be converted into a successful validation result.

No adapter may expose production credentials to a guest or use the sandbox to execute a production response. Production execution remains disabled.

## Verification

Unit tests cover schema bounds, rejection of arbitrary command/environment fields, immutable job specifications, fail-closed capability admission, handle substitution, timestamp ordering/awareness, state/timestamp consistency, terminal-state evidence, termination confirmation, and bounded result envelopes. The reusable conformance harness is self-tested against an explicitly in-memory test fixture; a future provider must run it against its own isolated integration environment. These tests do not prove hypervisor isolation, egress enforcement, credential separation, or real job destruction because no provider is implemented.
