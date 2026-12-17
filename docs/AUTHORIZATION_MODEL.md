# Operator identity and authorization model

## Roles

| Role | Intended scope |
|---|---|
| `owner` | Full organization control, including operator administration |
| `admin` | Organization, operator, agent, policy and remediation administration |
| `security_operator` | Read dashboard indicators, agent inventory, security telemetry, and audit records; no credential or policy changes |
| `auditor` | Read audit records only |

## Permission identifiers

- `dashboard.read`
- `organization.manage`
- `operator.manage`
- `agent.read`, `agent.issue`, `agent.revoke`, `agent.rotate`
- `telemetry.read`, `audit.read`
- `incident.read`, `incident.manage`
- `policy.manage`, `remediation.approve`

## Persistence and local provisioning

The schema includes:
- `operators`: unique email, display name, active state, token digest, creation and revocation timestamps.
- `organization_memberships`: explicit organization/operator association, active state and role.
- Database constraints reject duplicate membership within one organization and role values outside the supported role set.

Operator credentials are issued only through the trusted local `aegis-admin create-operator` workflow. The high-entropy token is displayed once; only its SHA-256 digest is stored. The digest is not a password hash intended for low-entropy secrets: tokens must remain cryptographically random and high entropy.

## Implemented authentication boundary

The operator authentication helper:
1. Accepts a bearer credential and a required `X-AEGIS-Organization` UUID.
2. Looks up the operator only in the operator credential table, requiring an active operator and a null revocation timestamp.
3. Resolves an active organization membership for exactly the selected organization.
4. Derives the role from that persisted membership; no role or tenant identifier is trusted from a request body.
5. Rejects missing or invalid credentials with HTTP 401 and inactive organizations or missing/inactive membership with HTTP 403.

Agent and operator credentials are resolved against separate tables and cannot be used interchangeably. A token does not grant access to any other tenant merely because the operator belongs to one tenant.

The `require_operator_permission` dependency applies the existing deny-by-default role policy and returns HTTP 403 for denied permissions.

## Read-only operator APIs and tenant isolation

`GET /v1/dashboard/overview` requires `dashboard.read`, granted to owners, admins, and security operators but not auditors. It aggregates tenant-only agent and event counts, a rolling 24-hour event count, audit count, and metadata-only recent activity. It deliberately excludes telemetry payloads and arbitrary audit details.

The read APIs use the same verified operator identity and tenant boundary:
- `GET /v1/agents` requires `agent.read`; agent inventory includes credential status but never token material or token hashes.
- `GET /v1/events` requires `telemetry.read`; event payloads are returned only to roles explicitly granted that permission.
- `GET /v1/audit` requires `audit.read`; audit history is tenant-scoped.
- All three APIs use bounded `limit` (1–100) and non-negative `offset` pagination, deterministic newest-first ordering, and tenant-scoped counts.
- `owner` and `admin` can read all three categories; `security_operator` can read all three; `auditor` can read audit history only.

## Service-boundary enforcement and audit attribution

The first protected service operation is `revoke_agent`:
- It checks `agent.revoke` against the role on the authenticated operator identity.
- It scopes the agent lookup to both the target ID and the operator's authenticated organization. A cross-tenant target is indistinguishable from a missing target.
- It records `actor_type=operator` and the verified operator ID; caller-supplied actor or tenant fields are not accepted.
- The agent revocation and audit row are committed in one database transaction. A persistence failure rolls back the mutation and audit record together.
- Repeated revocation is rejected rather than silently reported as a new successful action.

The operation is exposed as `DELETE /v1/agents/{agent_id}`. The route requires an operator bearer token and `X-AEGIS-Organization` header, enforces `agent.revoke` through a route dependency, and calls the same permission-checking service. Missing or cross-tenant agents return HTTP 404; already-revoked credentials return HTTP 409. Success returns the agent ID and `revoked: true`. The response never includes credential material.

Incident management is separately permission-gated: owners, admins, and security
operators can acknowledge, assign, annotate, and resolve incidents; auditors
cannot. Assignees must be active operators with active membership in the same
organization. All incident mutations append operator-attributed audit records
in the same database transaction.

## Human-governed response and dry-run authorization

Response proposals are restricted to the `agent.revoke` action and require
`incident.manage` to create. A separate operator must hold
`remediation.approve` to approve or reject; the requester cannot approve
their own proposal. Security operators can propose but cannot approve. The
dry-run endpoint additionally revalidates the evaluating operator's current
active identity and membership role, and requires both `remediation.approve`
and `agent.revoke`. It rechecks that the approving operator remains active
and retains same-tenant approval membership. All proposal decisions and
dry-run evaluations are attributed to the verified operator and appended to
the audit history.

The dry-run result is not an execution authorization token and cannot be used
to invoke an action. The endpoint contains no executor and never changes
agent state.

## Current boundary and limitations

Operator authentication, protected agent inventory, telemetry and audit read APIs, bounded pagination, the agent-revocation HTTP route, service-level agent revocation, and trusted local operator token rotation/revocation commands are implemented. There is still no public operator enrollment/login flow or complete administrative service surface. The selected-organization header is a tenant selector, not proof of membership; the database lookup is the proof.

The audit database trigger blocks ordinary UPDATE and DELETE operations, but a database owner or superuser can bypass it. This is not cryptographic immutability or externally anchored tamper evidence.

## Security invariants

1. Resolve operator identity from a verified operator-only credential.
2. Resolve active membership for the explicitly selected organization.
3. Derive role from persisted membership, never request data.
4. Check permission at each privileged service boundary.
5. Scope every target lookup to the authenticated organization.
6. Attribute privileged actions to the verified operator.
7. Commit protected mutations and audit records atomically; fail closed on audit persistence failure.
8. Never let an agent credential or AI/model output acquire operator privileges.
