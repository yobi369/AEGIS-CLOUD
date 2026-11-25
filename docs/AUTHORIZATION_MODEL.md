# Operator authorization model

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

## Enforcement contract

The policy module is deny-by-default: unknown roles and permission identifiers
never grant access. Application code must call `require_permission` at each
privileged boundary. It must obtain the role from an authenticated operator
identity and an active organization membership, never from request data,
telemetry, model output, or a caller-supplied header.

A role is not an identity. This policy module does not authenticate operators,
create memberships, establish tenant scope, or protect an API endpoint by itself.
Those capabilities remain unimplemented until the operator identity and
membership persistence layer is added. The current local provisioning CLI
continues to be a trusted-host workflow and is not remotely exposed.

## Security invariants

1. Resolve operator identity from a verified credential.
2. Resolve active membership for the target organization.
3. Check the requested permission using this policy.
4. Deny if identity, membership, tenant scope, role, or permission is missing.
5. Record privileged actions with the verified operator as actor.
6. Never let an agent credential or AI/model output acquire operator privileges.

## Deliberate boundary

This is the first policy layer, not a claim of end-to-end RBAC enforcement.
Before remote operator endpoints are enabled, AEGIS CLOUD must add durable
operator identities, organization memberships, secure bootstrap, credential
revocation/rotation, authenticated dependencies, tenant-scoped queries, and
audit attribution tests.
