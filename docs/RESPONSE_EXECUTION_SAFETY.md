# Response execution safety gate

**Status:** Implemented as an audited dry-run preflight only. No executor exists.

## Purpose

The gate evaluates whether an approved response proposal is eligible for a future,
separately implemented executor. It is a safety boundary, not an execution service.
The current allowlist contains exactly one action: `agent.revoke`.

## Dry-run endpoint

`POST /v1/response-proposals/{proposal_id}/dry-run`

Requires an operator bearer token, `X-AEGIS-Organization`, and the
`remediation.approve` permission. The service also checks that the evaluating
operator currently has both `remediation.approve` and `agent.revoke` through
an active membership in the selected organization.

The response is an eligibility report with:
- `mode: dry_run`
- `eligible`: true only when every preflight check passes
- named checks with pass/fail and a bounded explanation
- `execution_performed: false`
- `audit_recorded: true` only after the audit transaction commits

## Required checks

1. The proposal is approved by a distinct operator, not its requester.
2. The approving operator still exists, is active and unrevoked, and retains an
   active same-organization membership with `remediation.approve`.
3. The proposal has not expired at evaluation time.
4. The incident and target agent are both scoped to the authenticated tenant.
5. The incident is not resolved.
6. The target agent still exists and has not already been revoked.
7. The requested action is exactly `agent.revoke`.
8. The evaluating operator remains active, retains the same active membership
   role used for authentication, and currently holds both required permissions.
9. The complete evaluation is durably appended to the audit history.

A failed precondition makes the result ineligible. Failure to persist the audit
record returns HTTP 503 and fails closed; no executor is called.

## Explicit non-capabilities

- The endpoint does not revoke, isolate, disable, or otherwise modify an agent.
- It does not run shell commands, scripts, URLs, patches, or model-generated code.
- It does not contact an edge agent or cloud provider.
- It does not establish that the proposed action is operationally safe, reversible,
  or likely to resolve the incident.
- It does not replace a future policy engine. Current policy evaluation is the
  existing deny-by-default role/permission policy plus the strict action allowlist.
- It does not guarantee audit immutability against database owners or superusers.

## Isolated simulation boundary\n\nThe separate `POST /v1/response-proposals/{proposal_id}/simulate` endpoint re-runs this gate and applies the allowlisted `agent.revoke` transition to a fresh immutable in-memory fixture. The simulation result is separately audited and explicitly reports `production_execution_performed: false`. The live agent row is read for eligibility only; the simulator receives no ORM object, credentials, database session, network client, shell, or cloud connector.\n\nThis deterministic fixture is not a container, VM, or security sandbox and does not prove real-world isolation or successful live remediation. See [Isolated response simulation](ISOLATED_RESPONSE_SIMULATION.md).\n\n## Next requirements before any executor

A future executor must be a separate milestone and must re-check approval,
expiry, tenant ownership, current target state, policy, and audit availability
inside the execution transaction. It must use a typed action handler, least-
privilege credentials, idempotency, bounded timeouts, explicit rollback strategy,
and independent post-action verification. Production execution must remain
disabled until sandbox validation and security review are complete.
