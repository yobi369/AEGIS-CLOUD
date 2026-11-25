# Operator identity and authorization model

## Roles

| Role | Intended scope |
|---|---|
| `owner` | Full organization control, including operator administration |
| `admin` | Organization, operator, agent, policy and remediation administration |
| `security_operator` | Read security telemetry and audit records; no credential or policy changes |
| `auditor` | Read audit records only |

## Permission identifiers

- `organization.manage`
- `operator.manage`
- `agent.issue`, `agent.revoke`, `agent.rotate`
- `telemetry.read`, `audit.read`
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

The `require_operator_permission` dependency applies the existing deny-by-default role policy and returns HTTP 403 for denied permissions. It is a reusable enforcement dependency for future operator routes.

## Current boundary and limitations

These helpers and their unit tests are implemented, but they are not yet attached to any privileged operator HTTP routes because no such routes currently exist. Operator authentication is therefore not yet a complete public API login or session system. The selected-organization header is a tenant selector, not proof of membership; the database lookup is the proof.

Operator token rotation and revocation commands, remote enrollment, rate limiting, and audit attribution for privileged API actions remain future work. Do not expose privileged endpoints until they use both the authentication and permission dependencies and write audit records using the verified operator identity.

## Security invariants

1. Resolve operator identity from a verified operator-only credential.
2. Resolve active membership for the explicitly selected organization.
3. Derive role from persisted membership, never request data.
4. Check permission at each privileged service or route boundary.
5. Deny if identity, membership, tenant scope, role, or permission is missing.
6. Attribute privileged actions to the verified operator.
7. Never let an agent credential or AI/model output acquire operator privileges.
