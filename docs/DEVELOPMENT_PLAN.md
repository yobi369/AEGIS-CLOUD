# AEGIS CLOUD — Development Plan

**Current stage:** Foundation

## Working rules

- Work in small, reviewable commits.
- Preserve existing source projects; integrate through adapters and versioned contracts.
- Never claim a feature is complete until implementation and tests support the claim.
- Keep secrets, real customer telemetry, and sensitive infrastructure details out of Git.
- Require a threat-model update for new trust boundaries or privileged actions.
- Every milestone includes tests, CI, documentation, and a clear acceptance checklist.

## Milestone 0 — Repository foundation

- [x] Establish project mission and scope.
- [x] Document initial logical architecture.
- [x] Document initial threats and required security tests.
- [x] Define phased delivery plan.
- [ ] Add development tooling and CI.
- [ ] Select and record initial implementation stack.
- [ ] Add contribution and vulnerability-reporting process.

## Milestone 1 — Secure application skeleton

Deliverables:
- Typed application entry point and health/readiness endpoints.
- Configuration validation with safe defaults.
- Structured logging with sensitive-field redaction.
- Database migration baseline.
- Unit and integration test harness.
- CI for formatting, linting, tests, and dependency/security checks.

Acceptance:
- Application starts locally from documented instructions.
- Missing required configuration fails clearly and safely.
- Health endpoint reveals no secrets or internal configuration.
- CI runs reproducibly on pull requests.

## Milestone 2 — Identity and tenant isolation

Deliverables:
- Organization and membership model.
- Human identity integration.
- Workload identity for edge connectors.
- Centralized authorization policy interface.
- Tenant-scoped repositories and database access patterns.

Acceptance:
- All protected operations require authenticated identity.
- Tenant identity is derived from trusted authentication context.
- Automated negative tests prove cross-tenant access is denied.
- Credential revocation is enforced.

## Milestone 3 — Telemetry ingestion and audit

Deliverables:
- Versioned event envelope.
- Authenticated ingestion API.
- Schema, size, timestamp, replay, and quota checks.
- Evidence provenance metadata.
- Audit events for security-sensitive operations.

Acceptance:
- Invalid payloads are rejected.
- Accepted events have stable IDs and attributable sources.
- Tenant isolation is tested on every event retrieval path.
- Audit failures block protected state changes.

## Milestone 4 — Investigation and temporal correlation

Deliverables:
- PacketWhisperer adapter contract.
- Evidence-linked finding schema.
- Chronos correlation adapter.
- Incident timeline API and UI.

Acceptance:
- Findings reference accepted evidence IDs.
- Model output is validated and treated as untrusted.
- Missing analysis is represented as unavailable, never fabricated.

## Milestone 5 — Isolated validation

Architecture decision: [Disposable sandbox runtime](decisions/0001-disposable-sandbox-runtime.md). The selected high-assurance target is a disposable Firecracker microVM on dedicated KVM hosts behind a provider-neutral adapter. This is a design decision only; no external runtime is implemented.

Deliverables:
- [x] Provider-neutral typed CyberSandbox runtime adapter contract and capability admission policy.
- Disposable, isolated test environments.
- Simulation result schema.
- Policy regression tests.

Acceptance:
- [x] Contract rejects providers that do not declare required high-assurance controls.
- Simulations cannot access production credentials or networks by default.
- Results are attributable, reproducible, and retained according to policy.


- [x] Provider-neutral typed sandbox adapter protocol, bounded immutable job specification, normalized lifecycle/result models, and high-assurance capability admission policy (no provider implementation).
- [x] Contract tests reject shared-kernel containers, missing required controls, arbitrary commands, environment secrets, unbounded resources, and egress enablement.

Contract details: [Sandbox runtime adapter contract](SANDBOX_RUNTIME_CONTRACT.md).

## Milestone 6 — Human-governed remediation

Deliverables:
- [x] Typed, tenant-scoped response proposal schema with a strict `agent.revoke` allowlist.
- [x] Distinct human approval/rejection workflow, expiry handling, and operator-attributed audit records.
- [x] Audited dry-run gate revalidating approval, expiry, tenant ownership, incident and agent state, current membership, and role/action permissions.
- [x] Deterministic in-memory simulation for the allowlisted `agent.revoke` action, with immutable fixture state and audit evidence.
- [ ] External sandbox runtime with enforced isolation, egress denial, credential separation, rollback, and independent verification records.

Acceptance:
- [x] No production-impacting action occurs during proposal, dry-run evaluation, or in-memory simulation.
- [x] Arbitrary shell execution is not exposed.
- [ ] Production execution remains disabled until the executor has explicit authorization, external sandbox validation, rollback, and independent verification.
- [ ] Failed or uncertain verification is never reported as success.

## Milestone 7 — Privacy-preserving federation

Deliverables:
- Opt-in intelligence sharing.
- Sharing policy and data minimization.
- Tenant consent and revocation.
- Provenance and abuse reporting.

Acceptance:
- Sharing is disabled by default.
- No raw telemetry is shared without explicit policy and authorization.
- Revocation prevents future sharing and follows documented retention obligations.

## Definition of done

A feature is done only when implementation, tests, security review, documentation, observability, and operational limitations are addressed. A passing unit test alone is not proof of production readiness.
