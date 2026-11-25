# AEGIS CLOUD — Initial Threat Model

**Status:** Initial / incomplete  
**Review required:** Before any production deployment  
**Scope:** Foundation architecture

## 1. Security objectives

- Preserve confidentiality and integrity of each organization's data.
- Prevent unauthorized cross-tenant access.
- Authenticate human and machine identities.
- Preserve provenance and integrity of security evidence.
- Prevent untrusted analysis output from directly triggering privileged actions.
- Ensure production-impacting remediation is authorized, bounded, logged, and verifiable.
- Minimize sensitive data transferred outside customer-controlled environments.

## 2. Assets

- Organization and membership records.
- Human identities, workload identities, tokens, and signing keys.
- Telemetry, packet metadata, evidence artifacts, and incident timelines.
- Detection rules, model prompts, analysis outputs, and policy configurations.
- Remediation proposals, approvals, execution credentials, and rollback artifacts.
- Audit records, encryption keys, backups, and deployment configuration.

## 3. Trust assumptions

No external connector, tenant-supplied field, model output, cloud event, or imported artifact is trusted solely because it is syntactically valid.

Cloud providers and identity providers are dependencies, not substitutes for application-level authorization. Administrators are privileged but their actions must remain attributable and auditable.

## 4. Threats and mitigations

| Threat | Example | Required mitigation |
|---|---|---|
| Broken tenant isolation | Tenant A changes an object ID to read Tenant B evidence | Derive tenant from authenticated identity; enforce authorization at every data access; negative isolation tests |
| Credential theft | Stolen edge token submits forged telemetry | Short-lived scoped credentials, rotation, revocation, rate limits |
| Replay or event forgery | Re-submit an old event as new evidence | Nonces or idempotency keys, timestamps, signed envelopes where appropriate |
| Malicious connector | Compromised sensor exports secrets | Least privilege, local minimization, egress policy, connector revocation |
| Prompt or instruction injection | Malicious log content instructs an AI agent to run a command | Treat telemetry and model output as data; no direct tool authority; strict schemas and policy gates |
| SSRF | User-controlled URL causes access to internal metadata services | Avoid arbitrary URL fetches; destination allowlists; DNS/IP validation; redirect restrictions; egress controls |
| DNS rebinding | Host resolves publicly then privately | Resolve and validate at connection time; pin validated destination where feasible; block private, loopback, link-local and reserved ranges |
| Cross-tenant intelligence leakage | Shared indicator includes customer identifiers | Explicit opt-in sharing, minimization, review, aggregation thresholds where applicable |
| Supply-chain compromise | Malicious dependency or build artifact | Lockfiles, dependency scanning, provenance, signed releases, minimal build permissions |
| Audit tampering | Privileged user edits or deletes security records | Append-oriented audit design, restricted write path, external immutable export where required |
| Unsafe remediation | AI-generated patch disables a production service | Human approval, allowlisted action types, isolated testing, staged rollout, rollback, post-action verification |\n| Simulation mistaken for execution | An operator interprets a fixture transition as proof that a live agent was revoked | Distinct simulation mode and IDs, explicit non-execution fields, immutable disposable fixture, audit evidence, no live-object mutation |
| Stale or revoked approval | An approved proposal is evaluated after expiry or after the approver loses membership | Recheck approval, expiry, approver status, tenant membership, target state, and current role permissions at the dry-run boundary |
| Denial of service | Oversized event floods ingestion | Request limits, quotas, backpressure, bounded queues, abuse monitoring |
| Secret exposure | Tokens appear in logs or exception traces | Secret redaction, managed secret storage, short-lived credentials, log review |

## 5. High-risk design constraints

1. AI-generated output is advisory and untrusted.
2. No model or connector receives unrestricted production credentials.
3. Remediation executor accepts typed, allowlisted actions rather than arbitrary shell strings.
4. Every protected resource lookup includes an authorization check scoped to the authenticated organization.
5. Raw telemetry sharing is disabled by default.
6. Security-sensitive changes fail closed if required authorization or audit controls are unavailable.
7. SSRF defenses must account for DNS rebinding, redirects, IPv4/IPv6 representations, and cloud metadata endpoints.

## 6. Required verification tests

- Tenant A cannot read, update, delete, or infer Tenant B resources by changing identifiers.
- Revoked workload credentials are rejected.
- Replayed event submissions are detected or idempotently handled.
- Invalid and oversized event envelopes are rejected safely.
- Untrusted event text cannot alter agent policy or invoke tools.
- URL-fetching components reject loopback, private, link-local, reserved, and metadata destinations, including redirect and DNS-rebinding cases.
- An unapproved, self-approved, expired, cross-tenant, stale, or unauthorized response proposal is ineligible at the dry-run gate.
- A dry-run audit write failure returns an error and never produces an eligible result.
- Dry-run evaluation never changes agent state or invokes an executor.\n- In-memory simulation changes only a fresh immutable fixture; the live agent row, credentials, and external systems remain untouched.\n- Simulation audit failure returns an error and never reports an audited simulation result.
- Failed audit persistence prevents protected state changes.
- Secrets are absent from application logs and error responses.

## 7. Residual risks and limitations

This document is an initial threat model, not a completed security assessment. It does not establish that mitigations have been implemented or tested. Threat discovery, abuse-case testing, dependency review, privacy review, and independent security assessment remain necessary before production use.
