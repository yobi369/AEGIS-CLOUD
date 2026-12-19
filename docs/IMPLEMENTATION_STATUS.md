# Implementation status

**Release line:** v0.1 foundation  
**Status:** In progress — not production-ready.

## Implemented on the secure service foundation branch

- [x] Python package, FastAPI application factory, typed configuration, liveness, and database readiness endpoints.
- [x] Baseline HTTP security headers.
- [x] Global 1 MiB HTTP request-body cap enforced before application parsing, including requests without `Content-Length`.
- [x] Per-agent and aggregate per-tenant fixed-window ingestion quotas using atomic Redis scripts shared across API instances; production fails closed when Redis is unavailable and readiness checks Redis.
- [x] Global API request limiting by hashed network-peer IP, with shared Redis counters, HTTP 429/Retry-After, fail-closed backend errors, and health/readiness exemptions.
- [x] Production configuration rejects PostgreSQL connections without an explicit TLS `sslmode` (`require`, `verify-ca`, or `verify-full`).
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
- [x] Version-1 event envelope with timezone validation, strict fields, a 262,144-byte JSON payload bound, and configurable stale/future timestamp rejection.
- [x] Signed telemetry requests bound to the authenticated agent, exact raw request body, key ID, timestamp, and unique nonce; verification dispatches from a server-stored algorithm identifier (Ed25519 and ECDSA P-256/SHA-256).
- [x] Persistent per-agent nonce replay protection with unique database constraint, expiry cleanup, and bounded signature clock skew.
- [x] Agent-bound attestation challenge issuance with 256-bit random challenges, hash-only persistence, allowlisted purposes, 120-second expiry, atomic single-use consumption, and dedicated per-agent issuance quotas (5/minute, 30/day by default; shared Redis in production; fail-closed on backend errors). TPM/HSM evidence verification remains unimplemented.
- [x] One-time agent credential bundle export through trusted local provisioning to exclusive POSIX files with owner-only (`0600`) permissions; secret values are not printed to standard output in CLI mode, existing output paths are never overwritten, and failed database commits remove the handoff file.
- [x] Agent bearer-token and signing-key rotation can deliver replacement secrets through the same protected file workflow.
- [x] Event acceptance and audit record committed in one transaction; per-agent event idempotency.
- [x] PostgreSQL trigger rejects UPDATE and DELETE against audit records for ordinary database roles.
- [x] Automated tests for authentication, membership, permission policy, tenant isolation, credential lifecycle, API read/write behavior, pagination bounds, and audit rollback.
- [x] GitHub Actions quality workflow for Python 3.11 and 3.12.
- [x] PostgreSQL 16 migration verification and test execution in CI.

## Not implemented or not yet verified

- [ ] Public operator enrollment, interactive login, OIDC, browser sessions, and MFA.
- [ ] A production response executor, sandbox validation, rollback, and independent post-action verification; the current dry-run gate never executes actions.
- [ ] Alert retention controls, concurrent duplicate-detection hardening, and a dedicated alert evidence-retention policy.
- [x] Tenant-scoped, allowlisted response proposals with distinct human approval, bounded expiry, and atomic audit records; approval does not execute the action.
- [x] Audited dry-run response safety gate rechecking approval, expiry, tenant scope, incident state, target-agent state, current operator membership, and role/action permissions.
- [ ] Broader multi-signal correlation rules and calibrated severity/confidence.
- [ ] Cursor pagination, advanced filters, export controls, and telemetry field-level redaction.
- [ ] Trusted-proxy-aware end-client IP attribution, transport-level connection/concurrency limits, adaptive abuse detection, and retention/deletion policies.
- [ ] Tamper-evident hash chaining, externally anchored checkpoints, restricted database roles, and independent audit export.
- [ ] Production PostgreSQL deployment, backup/restore drills, monitoring, and operational failover verification.
- [x] Agent-side Ed25519 signing provider backed by an allowlisted OS keyring (Linux Secret Service, Windows Credential Manager, macOS Keychain), with fail-closed backend selection, import/read-back verification, signing, and key deletion.
- [x] Agent-side ECDSA P-256/SHA-256 signer backed by the same allowlisted OS keyring policy, with PKCS#8 import, P-256 key validation, read-back verification, signing, and deletion. OS keyring storage is not hardware-backed.
- [ ] Hardware-backed non-exportable signing keys (TPM/HSM provider), device key attestation, edge mTLS, and automated fleet-wide key rotation/rollout. Algorithm-agile key registration and ECDSA P-256/SHA-256 verification are implemented; TPM-backed key custody and quote verification remain unimplemented. OS keyring storage is not claimed to be hardware-backed; protected local credential files remain provisioning handoff artifacts only.
- [x] Atomic attestation enrollment service stages challenge consumption, Ed25519 public-key registration/rotation, and audit in one caller-owned transaction; software-test profile remains explicitly disabled by default and no public enrollment endpoint is exposed. See [Atomic attestation enrollment](ATTESTATION_ENROLLMENT.md).
- [x] Hardware-key and device-attestation architecture decision documented; implementation and hardware-in-the-loop verification remain outstanding. See [Hardware-backed agent keys and device attestation](HARDWARE_KEY_ATTESTATION_DESIGN.md).
- [x] Fail-closed, versioned attestation-provider dispatch boundary with explicit profile enablement, evidence-type matching, authenticated identity/challenge/purpose binding, provider assurance checks, and no fallback. No TPM/HSM verifier is included. See [Attestation provider boundary](ATTESTATION_PROVIDER_BOUNDARY.md).
- [x] TPM 2.0 quote-plus-certify profile decision: server-pinned AK trust, PCR policy, challenge/key binding, TPM Name validation, and explicit Ed25519 compatibility gate documented. The profile is not implemented, registered, or enabled. See [TPM 2.0 attestation profile](TPM2_ATTESTATION_PROFILE.md).
- [ ] PacketWhisperer adapter and controlled integration with other AEGIS components.

Response proposal and dry-run details: [Response execution safety](RESPONSE_EXECUTION_SAFETY.md).

## Security and deployment boundary

Operator access is API-token based, not a browser login system. Operator credentials are provisioned and managed through trusted local CLI commands. The organization header selects a tenant; database membership verification proves access.

Telemetry read responses include stored event payloads. Payloads are untrusted data and may contain customer-sensitive information; grant `telemetry.read` only to roles that need it and minimize data at the edge.

The audit database trigger blocks ordinary UPDATE and DELETE operations, but database owners or superusers can bypass it. This is not cryptographic immutability or independently anchored tamper evidence.

Do not deploy this foundation as a production security service until deployment hardening, operational controls, privacy review, and independent security testing are complete.
