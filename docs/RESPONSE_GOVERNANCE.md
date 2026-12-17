# Response Proposal Governance

AEGIS CLOUD separates investigation, authorization, and execution.

## Initial allowlist

The first proposal workflow accepts only `agent.revoke`. Arbitrary shell commands, scripts, URLs, model-generated instructions, and free-form execution payloads are not accepted.

## Lifecycle

1. An owner, administrator, or security operator creates a proposal against an active incident and an active agent in the same organization.
2. The proposal records its rationale and expires after 1–240 minutes (60 minutes by default).
3. An owner or administrator other than the proposer approves or rejects it.
4. Expired proposals transition to `expired`; already-decided proposals cannot be decided again.
5. Every creation and decision is written to the incident's audit timeline in the same database transaction.

## Approval is not execution

An approval changes only the proposal record. It does not revoke credentials, isolate an agent, run commands, change cloud resources, or otherwise affect production. A future execution service must independently re-check tenant scope, current target state, authorization, policy, expiry, audit availability, and rollback capability before performing any action. If those checks fail, it must fail closed.

The proposal record is an authorization artifact, not proof that remediation occurred.
