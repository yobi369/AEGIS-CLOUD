# Implementation status

**Release line:** v0.1 foundation  
**Status:** In progress — not production-ready.

## Implemented on the secure service foundation branch

- [x] Python package, FastAPI application factory, typed configuration, liveness, and database readiness endpoints.
- [x] Baseline HTTP security headers.
- [x] Production database configuration requires PostgreSQL via psycopg and explicit TLS (`sslmode=require`, `verify-ca`, or `verify-full`); tests cover rejecting plaintext and accepting certificate-verified connections.
- [x] Streaming ASGI request-body cap (1 MiB) checks both declared Content-Length and chunked bodies without buffering; oversized requests receive 413 before route parsing. Tests cover boundary, declared oversize, and streamed oversize cases.
- [x] SQLAlchemy models and Alembic migrations for organizations, operators, memberships, agents, telemetry events, and audit records.
- [x] High-entropy agent and operator bearer credentials; only SHA-256 token digests are persisted.
- [x] Agent authentication checks credential validity, revocation, and organization activation.
- [x] Operator authentication verifies active identity, active organization, and active membership; role is derived from persisted membership.
- [x] Trusted local CLI for organization creation, agent issuance/rotation/revocation, operator provisioning, and operator token rotation/revocation.
- [x] Deny-by-default role/permission policy, enforced at operator route and service boundaries.
- [x] Tenant-scoped security dashboard overview with agent counts, telemetry volume, rolling 24-hour event count, audit count, and metadata-only recent activity.
- [x] Deterministic `AUTH-001` failed-authentication detection during telemetry ingestion.
- [x] Persisted, tenant-scoped security alerts with stable fingerprints, evidence event references, severity/confidence metadata, and system-attributed audit records.
- [x] Permission-gated `GET /v1/alerts` API with tenant isolation, pagination, and optional lifecycle-status filtering.
- [x] Alert acknowledgement, same-tenant assignment, resolution summaries, and append-only investigation notes.
- [x] Audit-backed chronological alert activity endpoint with role and tenant enforcement.
- [x] Tenant-scoped incident records with composite tenant-enforced alert associations.
- [x] Deterministic 30-minute cross-agent alert clustering, explainable low-confidence classification, and idempotent incident upsert.
- [x] Permission-gated incident list and detail APIs with source alert references.
- [x] Chronological incident timeline merging linked event metadata and alert/incident audit activity without exposing raw telemetry payloads.
- [x] Incident acknowledgement, same-tenant assignment, append-only investigation notes, and documented resolution with atomic operator audit records.
- [x] Tenant-scoped agent inventory with active/revoked credential status; token material and token hashes are excluded from responses.
- [x] Tenant-scoped telemetry read API, permission-gated to roles with `telemetry.read`.
- [x] Tenant-scoped audit history API.
- [x] Bounded offset pagination (limit 1–100), deterministic newest-first ordering, and tenant-scoped result counts for agent, telemetry, and audit read APIs.
- [x] Protected tenant-scoped agent revocation with atomic operator-attributed audit record.
- [x] Version-1 event envelope with timezone validation, strict fields, and a 262,144-byte JSON payload bound.
- [x] Event acceptance and audit record committed in one transaction; per-agent event idempotency.
- [x] PostgreSQL trigger rejects UPDATE and DELETE against audit records for ordinary database roles.
- [x] Automated tests for authentication, membership, permission policy, tenant isolation, credential lifecycle, API read/write behavior, pagination bounds, and audit rollback.
- [x] GitHub Actions quality workflow for Python 3.11 and 3.12.
- [x] PostgreSQL 16 migration verification and test execution in CI.
- [x] Tenant-scoped, allowlisted response proposals with distinct human approval, bounded expiry, and atomic audit records; approval does not execute the action.
- [x] Audited dry-run response safety gate rechecking approval, expiry, tenant scope, incident state, target-agent state, current operator membership, and role/action permissions.
- [x] Audited in-memory simulation for the typed `agent.revoke` action using a fresh immutable fixture; the live agent row is not mutated.
- [x] Provider-neutral sandbox adapter protocol and typed lifecycle models; high-assurance capability admission rejects shared-kernel containers and missing declared controls; consumer-side validators reject handle substitution, inconsistent lifecycle timestamps/state transitions, unconfirmed termination, and invalid/oversized result envelopes; a reusable async provider-conformance harness is self-tested against a test-only in-memory fixture.
- [x] Read-only host preflight evaluator for caller-supplied observations and a Linux filesystem probe that hashes pinned Firecracker, jailer, and guest artifacts; reads KVM/TAP access, cgroup v2, seccomp indicators, namespace presence, CPU/memory capacity, and disk availability. It deliberately leaves seccomp-profile, deny-egress policy, read-only artifact storage, and teardown verification false, so its snapshot cannot qualify a host for execution. The probe does not execute commands or mutate the host.
- [x] Signed host preflight attestation binds the complete snapshot, host reference, caller-generated challenge, attestor key ID, issue time, and expiry; verification enforces exact challenge matching, atomic one-time challenge consumption through an injected replay store, trusted public keys, a five-minute snapshot freshness bound, and a five-minute maximum attestation lifetime. Signature, tampering, freshness, challenge replay, and fail-closed store outage tests passed in Python 3.11 and 3.12 CI. This authenticates evidence origin/integrity but does not prove control enforcement or enable host execution.
- [x] PostgreSQL integration test verifies that host attestation challenges are consumed through the durable SQL replay store exactly once; passed in Python 3.11 and 3.12 CI.
- [x] Composed Linux probe-to-admission evaluation with fail-closed integration tests; admission thresholds reject negative, non-integer, and out-of-bound values.\n- [x] Host runtime broker security contract covering privilege separation, local IPC authentication, replay protection, independent policy checks, idempotency, resource ownership, cleanup, and crash recovery (design only).\n- [x] Non-privileged broker wire models, canonical authorization payload/fingerprint generation, injected signature-verifier and replay-store interfaces, and fail-closed request-binding/time-window validation with deterministic tests.\n- [x] Broker job lifecycle state graph, immutable revisioned snapshots, tenant-scoped idempotency reservation contract, compare-and-set transition protocol, and thread-safe in-memory concurrency fixture with tests (no durable production store).
- [x] Full-request Ed25519 broker authorization signatures: the signed bytes bind all authorization claims, the complete typed sandbox job specification, pinned image digest, resource limits, timeout, deny-egress setting, and idempotency key; unknown keys and invalid signatures fail closed. Verified in Python 3.11 and 3.12 CI on PR #14.
- [x] PostgreSQL one-time replay nonce persistence uses composite `(scope_id, key_id, nonce)` uniqueness so tenant A, tenant B, and distinct signing keys cannot collide or share replay state. Migration `0015_scoped_broker_nonces` upgrades existing rows into a legacy-global scope; migration-object verification and cross-tenant/key concurrency tests passed in Python 3.11 and 3.12 CI. Host-preflight challenges use a separate host-and-attestor scope in the same durable store.
- [x] Non-privileged broker admission orchestration requiring an injected exact-proposal approval verifier before signature/nonce validation and tenant-scoped reservation; nonce and reservation share a savepoint, with caller-owned commit before any side effect. PostgreSQL rollback, approval-gate, and replay tests passed in Python 3.11 and 3.12 CI on PR #14. The SQL proposal verifier is implemented and tested; production signing-key custody and IPC remain unimplemented.
- [x] End-to-end PostgreSQL admission integration composes the real tenant-scoped Ed25519 key verifier, SQL nonce store, approved-proposal verifier, signature helper, and job reservation. Valid admission, nonce replay rejection, signed-job tampering rejection, and the no-execution boundary passed in Python 3.11 and 3.12 CI. No dispatch or host execution occurs.
- [x] SQL-backed approved-proposal verifier and migration `0013_proposal_req_binding`: proposals now bind a unique broker request ID and policy version; admission checks exact tenant/proposal/request/action/target/policy claims, approval and expiry, issuance after approval, envelope expiry no later than proposal expiry, active requester/approver/agent/organization/incident, separation of duties, and current approver `remediation.approve` membership. Verified in Python 3.11 and 3.12 CI on PR #14.
- [x] Tenant-scoped Ed25519 public-key registry and SQL verifier; migration `0014_broker_auth_keys`. Keys are scoped to tenant/audience and validity window, limited to 90-day registrations, cannot be backdated beyond 30 seconds, and are immutable after registration with one-way revocation. A composite foreign key binds the registering operator to the same tenant; registration/revocation are operator-attributed audit events. PostgreSQL migration, immutability-trigger, membership-binding, and lifecycle tests passed in Python 3.11 and 3.12 CI on PR #14. Private signing keys are never stored.

## Not implemented or not yet verified

- [ ] Public operator enrollment, interactive login, OIDC, browser sessions, and MFA.
- [ ] A production response executor, external sandbox runtime, rollback, and independent post-action verification. The in-memory simulator is not a security isolation boundary.
- [ ] Host-level verification that KVM, cgroups, seccomp, network controls, and resource limits are actually enforced; current probe output is diagnostic evidence, not attestation.
- [ ] A privileged host executor, Firecracker VMM lifecycle, per-job namespaces/TAP devices, network policy enforcement, artifact quarantine, and verified teardown. The admission-only broker daemon, OS peer authentication, Unix-domain IPC, and systemd service template exist; they do not perform host mutation. Recovery observer signing now supports read-only systemd credentials, but this is not a KMS/HSM/TPM integration or a general broker-authorization signing service.
- [ ] Alert retention controls, concurrent duplicate-detection hardening, and a dedicated alert evidence-retention policy.
- [ ] Broader multi-signal correlation rules and calibrated severity/confidence.
- [ ] Cursor pagination, advanced filters, export controls, and telemetry field-level redaction.
- [ ] Rate limits, tenant quotas, and retention/deletion policies.
- [ ] Production broker-authorization key custody/rotation through a reviewed KMS/HSM or equivalent, independently retained external checkpoints/WORM storage, restricted database roles, and independent audit export. Recovery-observer keys have a systemd-credential signer adapter; deployment and key-rotation drills remain outstanding.
- [ ] Production PostgreSQL deployment, backup/restore drills, monitoring, and operational failover verification.
- [ ] Edge-agent signing/mTLS, replay windows, and clock-skew policy.
- [ ] PacketWhisperer adapter and controlled integration with other AEGIS components.

Response proposal and dry-run details: [Response execution safety](RESPONSE_EXECUTION_SAFETY.md).

In-memory simulation details: [Isolated response simulation](ISOLATED_RESPONSE_SIMULATION.md).

Sandbox adapter contract: [Sandbox runtime adapter contract](SANDBOX_RUNTIME_CONTRACT.md).

Firecracker provider design (architecture only): [Firecracker provider architecture](FIRECRACKER_PROVIDER_ARCHITECTURE.md).

Host preflight evaluator, Linux probe, and composed admission check: `aegis_cloud.host_preflight`, `aegis_cloud.linux_host_probe`, `aegis_cloud.linux_host_admission`, and `aegis_cloud.host_preflight_attestation`.

## Security and deployment boundary

Operator access is API-token based, not a browser login system. Operator credentials are provisioned and managed through trusted local CLI commands. The organization header selects a tenant; database membership verification proves access.

Telemetry read responses include stored event payloads. Payloads are untrusted data and may contain customer-sensitive information; grant `telemetry.read` only to roles that need it and minimize data at the edge.

The audit database trigger blocks ordinary UPDATE and DELETE operations, but database owners or superusers can bypass it. This is not cryptographic immutability or independently anchored tamper evidence.

The host probe trusts the configured expected SHA-256 digests and the local filesystem view. Its booleans are not signed attestation, do not prove that a binary is safe, and do not prove that kernel or network controls are enforced. Clock offset is an explicit input from a separate trusted time observer; it is not measured by the probe.

Do not deploy this foundation as a production security service until deployment hardening, operational controls, privacy review, and independent security testing are complete.


Host broker security contract (design only): [Host runtime broker security contract](HOST_BROKER_SECURITY_CONTRACT.md).

Non-privileged broker protocol, SQL authorization, Linux IPC socket adapter, and bounded admission-only service: `aegis_cloud.host_broker_protocol`, `aegis_cloud.sql_broker_authorization`, `aegis_cloud.sql_broker_replay_store`, `aegis_cloud.broker_ipc_protocol`, `aegis_cloud.linux_broker_ipc_server`, and `aegis_cloud.linux_broker_service`. The service authenticates and durably admits requests only; it has no dispatch, host mutation, or privileged operations. Startup now includes a read-only fail-closed gate that refuses to accept work while uncertain broker jobs exist; it does not reconcile or clear them. The service also holds a PostgreSQL advisory singleton lock and stops if its lock-owning database session changes. Signed host resource inventory verification is available in `aegis_cloud.broker_recovery_inventory_attestation`; `aegis_cloud.linux_recovery_inventory` provides a read-only collector for the six required resource namespaces; and `aegis_cloud.systemd_recovery_signer` provides systemd-credential-backed Ed25519 signing. These are libraries, not an independently deployed observer service: they do not authorize cleanup, transition jobs, dispatch workloads, or prove real-host isolation.

Broker job-state and idempotency contract: [Broker job-state and idempotency](BROKER_JOB_STATE_IDEMPOTENCY.md).

Broker crash-recovery contract: [Broker crash recovery](BROKER_CRASH_RECOVERY_CONTRACT.md); includes a pure evidence classifier and PostgreSQL recovery lease coordination, but no recovery worker or host operations.

Recovery observer: [Systemd credential-backed signing](RECOVERY_OBSERVER_KEY_CUSTODY.md) and [Linux inventory collector contract](RECOVERY_OBSERVER_DEPLOYMENT.md). The signer is host-local, not KMS/HSM custody; the collector is read-only library code, not a deployed service.

- [x] SQLAlchemy-backed broker job persistence with tenant-scoped database uniqueness, stable idempotent retries, tenant-filtered reads, and revision-checked atomic state transitions; migration `0008_broker_jobs`.
- [x] Append-only tenant/job-scoped dispatch-intent event ledger with unique event keys, launch-attempt binding, per-job sequence, and transactionally coupled `queued -> starting` transition; migration `0009_broker_job_events`. Verified passing in Python 3.11 and 3.12 CI.
- [x] PostgreSQL 16 integration tests for concurrent idempotent reservations, competing compare-and-set writers, transaction rollback, savepoint recovery, and frozen indeterminate state; verified passing in Python 3.11 and 3.12 CI on the current PR head.
- [x] Fail-closed crash-recovery state guard: generic transitions cannot move a job out of `indeterminate`.
- [x] Broker crash-recovery contract defining recovery-only startup, durable dispatch intent, resource ownership checks, evidence-first reconciliation, host quarantine, and failure-injection gates (design only).


- [x] PostgreSQL-only recovery lease persistence and fencing; migration `0010_broker_recovery_leases`. Competing ownership, expiry takeover, renewal/release, and stale-owner rejection tests passed in Python 3.11 and 3.12 CI.
- [x] Pure recovery evidence classifier; tests cover queued-without-intent, uncertain dispatch, unavailable host observations, active resource observations, and independently verified terminal evidence. Verified passing in Python 3.11 and 3.12 CI.

- [x] PostgreSQL append-only recovery evidence ledger added in migration `0011_broker_recovery_evidence`; hash-chain append/verification, idempotency, tenant isolation, mutation trigger, payload bounds, and corruption tests verified passing in Python 3.11 and 3.12 CI. The chain is tamper-evident, not source authentication or privileged-owner-proof immutability.
- Evidence ledger contract: [Broker recovery evidence ledger](BROKER_RECOVERY_EVIDENCE_LEDGER.md).
- [x] Portable Ed25519-signed recovery checkpoints derive tenant and job identity directly from the chain-verification result (the result itself records the exact queried tenant/job), then bind that identity with sequence, terminal hash, checkpoint time, and key ID. Callers cannot relabel a verified hash for another tenant/job. Tests passed in Python 3.11 and 3.12 CI.
- [x] Immutable external checkpoint archive contract requires write-once storage, object-lock receipt, matching SHA-256, version ID, and at least one year of retention from archive time; lock, digest, retention, and historical backfill tests passed in Python 3.11 and 3.12 CI. No provider WORM adapter or scheduled archive worker is deployed.
- [x] External broker request signer interface delegates complete-request signing to a caller-supplied KMS/HSM adapter; malformed signature lengths fail closed. Full-request signing, tamper rejection, and malformed-signer tests passed in Python 3.11 and 3.12 CI. No private-key implementation or production KMS connector is included.
- [x] Tenant-scoped Ed25519 public-key registry and SQL verifier; migration `0014_broker_auth_keys`. Keys are scoped to tenant/audience and validity window, limited to 90-day registrations, cannot be backdated beyond 30 seconds, and are immutable after registration with one-way revocation. A composite foreign key binds the registering operator to the same tenant; registration/revocation are operator-attributed audit events. Authenticated `operator.manage` routes list, register, revoke, and atomically rotate keys; registration requires proof-of-possession over the exact tenant/key/audience/public-key hash/validity claims. Proof validation, tenant scope, permissions, inventory, revocation, and atomic rotation rollback tests passed in Python 3.11 and 3.12 CI.
- [x] Bounded PostgreSQL nonce cleanup uses SKIP LOCKED, a 24-hour expiry grace period, and a caller-owned transaction with a maximum 10,000-row batch. Migration `0015_scoped_broker_nonces` adds an explicit scope to the composite nonce key so tenant broker requests and host-attestation challenges cannot collide across trust domains. Expiry-grace, batch-bound, repeatability, and invalid-input tests passed in Python 3.11 and 3.12 CI. No scheduled cleanup worker is deployed.
- [x] Bounded local broker IPC framing and peer-credential policy primitives: 4-byte length-prefixed strict JSON frames (64 KiB cap), duplicate-key/non-finite rejection, exact-length checks, typed request validation, and exact UID/optional GID allowlisting. Parser and policy tests passed in Python 3.11 and 3.12 CI.
- [x] Linux `SO_PEERCRED` reader extracts PID/UID/GID from an already-connected Unix socket supplied by the caller; it does not create or accept sockets. Kernel credential and non-Unix rejection tests passed in Python 3.11 and 3.12 CI. No listener or broker server is implemented.

- [x] Replay nonce namespace isolation; migration `0015_scoped_broker_nonces` changes uniqueness to `(scope_id, key_id, nonce)`. Broker authorization uses tenant scope; host preflight uses host-and-attestor scope. The migration preserves legacy nonce rows under a compatibility scope and rejects still-live legacy replays after upgrade. Cross-tenant reuse, same-tenant replay, host challenge replay, legacy replay, and PostgreSQL migration-object verification passed in Python 3.11 and 3.12 CI.

- [x] Production HTTP surface hardening: disable Swagger, ReDoc, and the OpenAPI schema endpoint in production; add production-only HSTS and a restrictive API Content Security Policy, plus cross-domain policy headers. Production configuration and endpoint/header behavior passed Python 3.11 and 3.12 CI tests.

- [x] Application lifecycle now disposes the SQLAlchemy engine and connection pool on ASGI shutdown; lifecycle cleanup test passed in Python 3.11 and 3.12 CI.

- [x] Production API container baseline: minimal Python image, production-default configuration, non-root UID/GID 10001, no .env or database files in build context, and no host privileges. CI builds and starts the image under a read-only root filesystem, tmpfs-only /tmp, dropped capabilities, and no-new-privileges; it verifies the liveness endpoint and production OpenAPI schema is disabled on Python 3.11 and 3.12. This is packaging validation, not a production deployment or independent security certification. See [production deployment boundary](PRODUCTION_DEPLOYMENT.md).

- [x] Production host-header validation: production configuration requires an explicit non-wildcard AEGIS_ALLOWED_HOSTS allowlist and FastAPI rejects unlisted Host headers through TrustedHostMiddleware. Empty/wildcard configuration and hostile Host-header tests passed in Python 3.11 and 3.12 CI; the restricted container smoke test supplies its explicit loopback host.

- [x] Production readiness now requires both a successful database query and exact equality between the deployed Alembic revision heads and the repository migration heads. Missing, stale, or unreadable schema state returns a generic 503 and does not disclose database details; current/stale schema tests passed in Python 3.11 and 3.12 CI.

- [x] PostgreSQL-backed broker IPC end-to-end coverage now drives the actual Linux Unix-socket service and client together. It verifies normal committed acknowledgement, acknowledgement loss after commit, ambiguous database commit acknowledgement, and fresh-session idempotency reconciliation. The suite also covers bounded signed inventory payloads, atomic one-time recovery challenge consumption under concurrent callers, and tenant/job/attempt/host ownership binding. These tests passed on Python 3.11 and 3.12 in the end-to-end PR validation; no host dispatch or privileged execution is performed.


## Recovery planning policy (software-only)

- [x] Added a pure operator-facing recovery planner that combines the durable job classifier with optional verified inventory facts. Inventory is accepted for planning only when tenant, job, launch-attempt and expected-host identities match and both observation and verification timestamps are fresh and non-future-dated.
- [x] Matching incomplete inventories and ambiguous or non-matching resource ownership produce a quarantine recommendation; mismatched or stale evidence produces manual review. Active resources are preserved, and terminal outcomes still require the existing independent evidence classifier.
- [x] Recovery plan fields make dispatch, job-state mutation, process signaling, resource deletion and quarantine clearance unrepresentable as enabled permissions.
- [ ] This planner does not persist quarantine records, acquire leases, enforce host isolation, execute reconciliation, or clear quarantine. Those remain separate implementation tasks.
- [ ] Unit tests are authored for Python CI. The current GitHub Actions runs are failing before runner assignment (runner ID 0 and no executed steps); therefore the new tests have not yet been demonstrated as passing. Real Linux/KVM/Firecracker validation remains deferred.

## Durable quarantine records and release authorization (software-only)

- [x] Added PostgreSQL models and migration `0016_broker_quarantine_cases` for tenant/job/launch-attempt-bound quarantine cases and single-use release authorization receipts.
- [x] Case creation is idempotent and rejects a second case for the same launch attempt. It requires an indeterminate job, the exact host/attempt-bound latest resource-inventory evidence, and a valid complete per-job evidence hash chain.
- [x] Release authorization receipts bind an approver identity, external authorization-evidence reference, proof hash, exact quarantine evidence hash, and short expiry. The store requires the caller to authenticate the approver and verify the proof before recording the receipt.
- [x] Recording a release requires a current PostgreSQL recovery lease with the exact owner/fencing token, a locked job row, a re-verified evidence chain, unchanged latest evidence, and an unexpired unused approval. The approval is consumed atomically with the case status update.
- [ ] A database release record is not host unisolation. No firewall, process, namespace, cgroup, guest, file, or hypervisor mutation is performed. No quarantine enforcement controller or production recovery worker exists.
- [ ] PostgreSQL integration tests are included and must pass against PostgreSQL 16 on the reconciled branch before this capability is considered validated.
