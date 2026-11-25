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

## Persistence foundation

The schema now includes:
- `operators`: unique email, display name, active state, token digest, creation and revocation timestamps.
- `organization_memberships`: explicit organization/operator association, active state and role.
- Database constraints reject duplicate membership within one organization and role values outside the supported role set.

The schema does not itself authenticate an operator. No public operator enrollment or login endpoint is enabled. Operator credentials must be issued only through a trusted provisioning workflow and stored as one-way digests.

## Enforcement contract

The policy module is deny-by-default: unknown roles and permission identifiers
never grant access. Application code must call `require_permission` at each
privileged boundary. It must obtain the role from an authenticated operator
identity and an active organization membership, never from request data,
telemetry, model output, or a caller-supplied header.

A role is not an identity. The current foundation includes persistence models
and policy definitions, but does not yet authenticate operators, resolve active
memberships per request, enforce tenant scope on privileged routes, or attribute
privileged audit events to verified operators.

## Security invariants

1. Resolve operator identity from a verified credential.
2. Resolve active membership for the target organization.
3. Check the requested permission using this policy.
4. Deny if identity, membership, tenant scope, role, or permission is missing.
5. Record privileged actions with the verified operator as actor.
6. Never let an agent credential or AI/model output acquire operator privileges.

## Deliberate boundary

Before remote operator endpoints are enabled, AEGIS CLOUD must add secure
credential provisioning, authentication dependencies, membership resolution,
credential revocation/rotation, tenant-scoped queries, and audit attribution
tests. Initial provisioning remains a trusted local workflow.
