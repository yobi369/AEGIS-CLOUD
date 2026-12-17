# ADR 0001: Disposable sandbox runtime for response validation

- **Status:** Accepted as an architecture decision; implementation not started
- **Date:** 2026-11-25
- **Decision owners:** AEGIS CLOUD maintainers
- **Scope:** Validation and simulation of proposed security responses; this ADR does not authorize production execution

## Context

AEGIS CLOUD currently supports typed response proposals, distinct human approval, an audited dry-run eligibility gate, and a deterministic in-memory simulation for the allowlisted `agent.revoke` action.

The in-memory simulator is deliberately not a security boundary. It creates no container or virtual machine, makes no network-isolation claim, and cannot prove that a real response is safe or effective. A future validation runtime must execute disposable workloads without granting them control-plane authority or access to production systems.

The platform is intended to remain cloud-agnostic and support customer-controlled environments, including private cloud and on-premises deployments.

## Decision

Define a provider-neutral sandbox runtime contract. The high-assurance reference implementation target is a **disposable Firecracker microVM on a dedicated KVM-capable host pool**, with one job per fresh microVM and destruction after completion.

The control plane must remain separate from the sandbox data plane. The sandbox receives a narrowly scoped, expiring job specification and synthetic or explicitly approved test fixtures—not production credentials, operator tokens, database connections, cloud credentials, or unrestricted customer telemetry.

No production-impacting response may be executed by this runtime. Its initial purpose is validation of typed response plans and test fixtures. Production execution remains a separate future capability requiring its own authorization, safety case, rollback design, and independent post-action verification.

## Options considered

### Firecracker microVMs on dedicated KVM hosts — selected high-assurance target

- Stronger workload boundary than a shared-kernel container.
- Disposable VM lifecycle supports per-job isolation and destruction.
- Requires dedicated KVM-capable infrastructure, host hardening, image management, and operational expertise.
- Must not be represented as available until host-level controls and adversarial isolation tests exist.

### Containers on a shared kernel — development-only option

- Convenient for local contract tests and trusted, non-hostile workloads.
- Shared host kernel means containers are not an equivalent isolation boundary to a microVM for hostile or untrusted code.
- May be used for developer convenience only when clearly labelled lower assurance; it must not satisfy the high-assurance sandbox acceptance criteria.

### Managed third-party sandbox — optional provider adapter

- May reduce infrastructure operations and provide useful isolation primitives.
- Introduces provider trust, data residency, availability, cost, and contractual dependencies.
- Can be integrated behind the same contract only after security and privacy review; provider claims must be independently validated.

## Trust boundaries and mandatory controls

1. **Control-plane separation:** Sandbox workloads cannot reach internal control-plane APIs, databases, metadata services, host management interfaces, or other tenants.
2. **Default-deny networking:** No outbound network egress by default. Any future exception must be explicit, destination- and protocol-scoped, time-bounded, policy-authorized, and audited. DNS access must not create an egress bypass.
3. **Credential separation:** No production secrets, long-lived credentials, operator bearer tokens, cloud credentials, or reusable agent credentials enter the sandbox. Job authorization is represented by a short-lived, single-job capability that is not accepted by production APIs.
4. **Disposable identity:** Every job has a unique identifier, isolated filesystem, fresh runtime instance, and bounded lifetime. Reuse across tenants or jobs is prohibited.
5. **Resource limits:** Enforce CPU, memory, disk, process, and wall-clock limits outside the guest. Terminate jobs that exceed limits.
6. **Typed input:** Accept versioned, schema-validated action descriptions and bounded fixtures. Never accept arbitrary shell commands, scripts, URLs, or model-generated executable instructions.
7. **Artifact quarantine:** Treat all outputs as hostile. Enforce size and type limits, malware scanning where applicable, safe parsing, provenance, retention limits, and tenant-scoped access before artifacts can leave quarantine.
8. **Auditability:** Record requester, approver, policy version, runtime/provider identity, image digest, job specification digest, start/end times, resource-limit outcomes, artifact digests, termination result, and verification status. Audit failure blocks job admission or result acceptance.
9. **Host hardening:** Dedicated hosts, minimal host services, patched hypervisor/kernel, restricted administrative access, secure boot where supported, monitored host integrity, and no customer workload co-tenancy with control-plane services.
10. **Independent verification:** A separate verifier evaluates the result against declared acceptance criteria. A sandbox exit code or model-generated summary is not proof of success.
11. **Fail-closed lifecycle:** If policy, identity, host attestation, network enforcement, audit, timeout, or termination cannot be confirmed, mark the job failed/indeterminate and do not advance the workflow.
12. **Tenant privacy:** Use synthetic fixtures by default. Any real customer data requires explicit tenant authorization, minimization, residency controls, and a documented retention/deletion policy.

## Provider-neutral contract

The future adapter should expose a small typed lifecycle, independent of provider SDKs:

- `capabilities()`: report supported isolation class and enforceable controls; callers must reject providers that do not meet the requested assurance profile.
- `create_job(spec)`: validate and admit a bounded, tenant-scoped job; return a non-secret job reference.
- `get_job(job_id)`: return normalized state and evidence metadata, never credentials.
- `collect_result(job_id)`: return quarantined artifact references and execution metadata, not trusted conclusions.
- `terminate_job(job_id)`: request termination and report whether destruction was independently confirmed.

The contract must use typed request/response models, explicit timeouts, idempotency, and normalized error states. Provider-specific clients and credentials remain in the trusted adapter service, never in the guest. An adapter must declare its assurance capabilities; it must not claim controls it cannot enforce and measure.

## Lifecycle

1. Revalidate the approved response proposal and current authorization in the control plane.
2. Build a minimal job specification from an allowlisted action and synthetic fixture.
3. Evaluate the requested assurance profile against provider capabilities and policy.
4. Admit the job only after identity, policy, capacity, and audit checks pass.
5. Launch a fresh disposable microVM with default-deny network policy and enforced resource/time limits.
6. Execute only the typed validation workload; do not expose a production executor.
7. Collect bounded outputs into quarantine and terminate the microVM.
8. Independently verify artifact provenance, expected outcome, and confirmed runtime destruction.
9. Persist the complete audit evidence. Any missing evidence yields failed/indeterminate status.

## Consequences

### Positive

- Keeps cloud-provider details behind an adapter boundary.
- Makes the trust boundary explicit before infrastructure implementation.
- Establishes a credible high-assurance target for hostile or untrusted validation workloads.
- Prevents the in-memory simulator from being misrepresented as a real sandbox.

### Costs and limitations

- Requires dedicated KVM infrastructure and operational hardening for the selected high-assurance target.
- Network isolation, host integrity, artifact handling, and destruction need integration and adversarial tests—not documentation alone.
- A provider-neutral interface cannot make a weak provider secure; capability enforcement and independent evidence remain mandatory.

## Acceptance criteria before claiming a real sandbox exists

- [ ] A concrete provider adapter implements the typed lifecycle contract.
- [ ] Dedicated host and hypervisor hardening are documented and independently reviewed.
- [ ] Tests demonstrate default-deny egress, including DNS and redirect/bypass attempts.
- [ ] Tests demonstrate isolation between jobs and tenants.
- [ ] Production credentials and control-plane access are absent and technically unreachable from guests.
- [ ] CPU, memory, disk, process, and time limits are enforced and tested.
- [ ] Artifact quarantine, provenance, size limits, and safe parsing are implemented.
- [ ] Termination and destruction are independently confirmed.
- [ ] Audit failure, provider failure, timeout, and uncertain states fail closed.
- [ ] Independent verification and retention/deletion controls are implemented.
- [ ] Security review and adversarial testing are complete.

Until these criteria are met, the only implemented simulation remains the in-memory fixture described in [Isolated response simulation](../ISOLATED_RESPONSE_SIMULATION.md). No real sandbox runtime or production executor is implemented.
