# AEGIS CLOUD — Initial Architecture

**Status:** Proposed architecture  
**Scope:** Foundation release  
**Last reviewed:** 2026-11-25

## 1. Mission

AEGIS CLOUD is designed as a cloud-agnostic cyber resilience platform connecting customer-controlled edge environments to a governed cloud control plane. It coordinates evidence collection, investigation, temporal correlation, isolated validation, and human-authorized remediation.

The architecture must preserve the autonomy and confidentiality of participating organizations.

## 2. Architectural principles

1. Separate the control plane from customer telemetry and execution environments.
2. Treat every organization, workload, connector, and operator as an independently authenticated principal.
3. Deny cross-tenant access unless an explicit, tested authorization policy permits otherwise.
4. Keep raw telemetry local by default; export only minimized, policy-approved data.
5. Preserve event provenance, source identity, collection time, and integrity metadata.
6. Make analysis explainable through evidence references rather than unsupported conclusions.
7. Require human approval for production-impacting remediation.
8. Make privileged actions bounded, idempotent where possible, auditable, and reversible.
9. Fail closed when authorization, policy evaluation, or required audit recording is unavailable.
10. Keep provider-specific infrastructure behind replaceable adapters.

## 3. Logical planes

### 3.1 Control plane

Responsibilities:
- Organization and workspace lifecycle.
- Identity federation and workload identity.
- Role and policy administration.
- Connector registration and revocation.
- Workflow orchestration.
- Approval management.
- Audit query and governance.

The control plane should store metadata and policy decisions, not become a default sink for unrestricted raw packet captures or customer secrets.

### 3.2 Data plane

Responsibilities:
- Receive authenticated, schema-validated telemetry envelopes.
- Apply tenant-scoped authorization and quotas.
- Persist permitted events and evidence references.
- Publish events to internal processing workflows.
- Enforce retention and deletion policies.

The data plane must not trust a tenant identifier supplied by an unauthenticated client. Tenant context must be derived from the authenticated principal and checked against the requested resource.

### 3.3 Edge plane

Responsibilities:
- Collect approved observations in customer-controlled networks.
- Buffer safely during connectivity loss.
- Sign or authenticate event submissions using workload credentials.
- Minimize and redact sensitive fields before export.
- Support local-only analysis policies.

Edge connectors must have narrowly scoped permissions and must not expose general remote command execution.

### 3.4 Intelligence and action plane

Adapters integrate specialist engines:
- PacketWhisperer AI: network investigation and evidence-grounded analysis.
- Chronos: temporal correlation and event reconstruction.
- CyberSandbox: isolated validation and simulation.
- Self-Modifying Software Studio: proposed code or configuration remediation.

Adapters communicate through versioned contracts. No engine receives broad control-plane credentials.

## 4. Core event lifecycle

1. A registered edge connector observes an event.
2. The connector validates and minimizes the observation locally.
3. It authenticates to the ingestion endpoint.
4. The ingestion service derives tenant identity from the authenticated workload.
5. Schema, size, timestamp, replay, and authorization checks run.
6. The accepted event receives a stable identifier and provenance record.
7. The event is stored according to tenant retention policy and queued for authorized processing.
8. An analysis adapter returns findings linked to evidence identifiers.
9. Correlation services construct an incident timeline.
10. If remediation is warranted, the platform creates a proposal, not an immediate production action.
11. An authorized human reviews the evidence, scope, impact, and rollback plan.
12. A policy-enforcing executor performs only the approved bounded action.
13. Independent verification records whether the intended outcome occurred.

## 5. Trust boundaries

| Boundary | Untrusted input | Required controls |
|---|---|---|
| Edge to ingestion | Connector payloads and credentials | Workload identity, TLS, schema validation, quotas, replay protection |
| Tenant to tenant | Shared indicators and references | Explicit sharing policy, minimization, authorization tests |
| Control to data plane | Workflow requests | Service identity, scoped permissions, signed context |
| AI adapter boundary | Model output and tool suggestions | Treat output as untrusted, validate schema, evidence references, policy gate |
| Remediation executor | Proposed commands or patches | Allowlist, approval, sandbox validation, bounded scope, rollback |
| Cloud provider boundary | Provider APIs and credentials | Least privilege, secret manager, provider adapter, audit |

## 6. Initial service boundaries

The first implementation should remain a modular monolith or a small number of independently testable services. Do not introduce microservices solely for appearance.

Suggested modules:
- identity: principals, organizations, memberships, workload credentials.
- policy: authorization decisions and sharing rules.
- ingestion: event envelope validation and acceptance.
- evidence: evidence metadata, provenance, retention references.
- audit: append-oriented security and administrative audit records.
- connectors: provider and edge integration interfaces.
- investigation: analysis adapter contracts and findings.
- correlation: incident timeline construction.
- remediation: proposal, approval, execution, verification state machine.

## 7. Initial technology direction

Technology choices remain provisional until the first implementation spike.

- API: Python with FastAPI or an equivalent typed HTTP framework.
- Persistence: PostgreSQL with tenant-scoped access patterns and migration discipline.
- Queue: provider-neutral interface; begin with a simple durable queue appropriate to the deployment.
- Object storage: S3-compatible abstraction for larger evidence artifacts, with encryption and retention controls.
- Identity: standards-based OIDC/OAuth2 integration and short-lived workload credentials.
- Deployment: OCI containers; local Compose for development; Kubernetes only when operational complexity justifies it.
- Observability: structured logs, metrics, traces, and security audit events with sensitive-field redaction.

## 8. Failure and safety behavior

- Identity provider unavailable: deny new privileged operations.
- Policy engine unavailable: deny protected access and all remediation.
- Audit sink unavailable: deny security-sensitive state changes that require audit.
- Queue unavailable: retain bounded local buffers and apply backpressure; do not silently drop accepted events.
- Analysis engine unavailable: mark analysis pending or unavailable; do not fabricate findings.
- Verification fails: mark remediation unsuccessful or uncertain, trigger escalation, and do not report recovery.
- Cloud connectivity lost: edge collection may continue only within configured local limits and retention policy.

## 9. Non-goals for the foundation milestone

- Autonomous production remediation.
- Unrestricted remote shell or command execution.
- Cross-tenant raw telemetry pooling.
- Claims of complete threat detection.
- Mandatory dependence on a single cloud vendor.
- Kubernetes deployment before a demonstrated operational need.

## 10. Architecture decision process

Material choices should be recorded in docs/decisions/ as Architecture Decision Records (ADRs), including context, options, decision, consequences, and status.
