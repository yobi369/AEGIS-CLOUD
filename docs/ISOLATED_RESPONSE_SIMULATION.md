# Isolated response simulation

**Status:** Implemented as an audited in-memory simulation. It is not a sandbox
runtime and is not production execution.

## Endpoint

`POST /v1/response-proposals/{proposal_id}/simulate`

Requires operator authentication and the `remediation.approve` permission.
The service re-runs the audited dry-run gate immediately before simulation.
Only an eligible proposal can produce a simulated state transition.

## Isolation boundary

The first simulator supports exactly one typed action: `agent.revoke`.
It creates a fresh immutable `SandboxAgentState` in process memory and applies
the transition to that fixture. It receives no ORM model, credential, database
session, cloud SDK, shell, URL, network client, or production connector.

The fixture contains only:
- The target agent UUID as a reference.
- An active/inactive boolean.
- A local generation counter.

The simulator returns a before/after state pair. The live agent row is read only
to establish current eligibility and is never passed to the simulator or mutated.
The simulation record is appended to the tenant audit history. If audit
persistence fails, the endpoint returns HTTP 503.

## Result semantics

- `mode: isolated_simulation` identifies the result as simulation.
- `eligible` reports the fresh dry-run gate result.
- `simulated` is true only when the in-memory transition ran.
- `production_execution_performed: false` is invariant.
- The simulation UUID is an audit correlation identifier, not an execution ID.

A successful simulation proves only that this deterministic fixture transition
ran. It does not prove that a real agent can be revoked, that a network is
isolated, or that a production response is safe or effective.

## Explicit non-capabilities

- No container, VM, Firecracker, Kubernetes, or external sandbox is created.
- No network access, external credentials, cloud APIs, edge-agent calls, shell
  commands, scripts, or model-generated code are available to the simulator.
- No production database state is changed by the simulated action.
- No rollback, live execution, or independent post-action verification exists.

A future real sandbox adapter requires a separately reviewed isolation design,
egress denial, credential separation, resource/time limits, reproducibility,
artifact controls, and independent verification before any production executor
is considered.
