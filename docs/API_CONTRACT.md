# AEGIS CLOUD API contract — v1

**Status:** Implemented foundation contract; not a production certification.

## Authentication and tenant selection

Agent ingestion requires an agent bearer token:

```http
Authorization: Bearer <agent-token>
```

Operator endpoints require an operator bearer token and an explicit tenant selector:

```http
Authorization: Bearer <operator-token>
X-AEGIS-Organization: <organization-uuid>
```

The server verifies the operator token, active organization, and active membership. The role is derived from persisted membership, never from request input. The selected-organization header is only a selector; membership lookup proves authorization.

Agent and operator credentials are stored as SHA-256 digests and are not interchangeable. Credential plaintext is shown once by trusted local provisioning commands.

## Agent telemetry ingestion

### `POST /v1/events`

The endpoint accepts an event from an authenticated agent and derives the organization from that agent record. Organization IDs are not accepted in the event body.

Accepted requests return HTTP `202`. A repeated event ID from the same agent returns `409`. Missing or invalid credentials return `401`; invalid schemas return `422`.

Example request:

```json
{
  "event_id": "d6b7a8a0-32d8-4b9c-bf5e-6b1c4d2a2a01",
  "schema_version": 1,
  "event_type": "network.flow.observed",
  "occurred_at": "2026-11-25T08:30:00Z",
  "payload": {
    "source": "edge-connector",
    "observation_ref": "local-reference-123"
  }
}
```

Constraints:
- `event_id` must be a UUID.
- `schema_version` is currently exactly `1`.
- `event_type` is 1–100 characters and restricted to letters, digits, dot, underscore, colon, and hyphen.
- `occurred_at` must include a timezone.
- `payload` must be a JSON object whose serialized UTF-8 representation is no larger than 262,144 bytes.
- Unknown top-level fields are rejected.

The event row and corresponding audit row are written in the same transaction. A failed audit write prevents event acceptance.

## Operator security dashboard

### `GET /v1/dashboard/overview`

Requires `dashboard.read` and returns tenant-scoped aggregate indicators:
- Total, active, and revoked agents.
- Total accepted telemetry events and events received in the last 24 hours.
- Total audit records.
- Up to 10 recent event metadata records and 10 recent audit activity metadata records.

The response includes generation time and the start of the 24-hour measurement window. Recent event entries intentionally omit event payloads. Recent audit entries omit arbitrary audit details. This summary endpoint is not a threat-severity classifier and does not infer that an event is malicious.

The `owner`, `admin`, and `security_operator` roles can access the overview. The `auditor` role cannot access it because the overview includes operational inventory and telemetry-volume indicators beyond audit-only scope.

## Operator agent inventory and revocation

### `GET /v1/agents?limit=50&offset=0`

Requires `agent.read`. Returns only agents belonging to the authenticated organization, ordered newest first. Each item contains the agent UUID, name, creation time, revocation time, and derived credential status (`active` or `revoked`). Credential tokens and token hashes are never returned.

### `DELETE /v1/agents/{agent_id}`

Requires `agent.revoke`. The target lookup is scoped to the authenticated organization. A missing or cross-tenant agent returns `404`; an already-revoked agent returns `409`. Success returns the agent UUID and `revoked: true`. The mutation and operator-attributed audit record commit atomically.

## Detection alerts

### `GET /v1/alerts?limit=50&offset=0&status=open`

Requires `alert.read`. Returns persisted detection leads for the authenticated organization only. Each item includes its stable fingerprint, rule metadata, severity, confidence, lifecycle status, first/last-seen timestamps, and event UUID evidence references. Raw telemetry payloads are not copied into alert records or responses. The optional `status` filter accepts `open`, `acknowledged`, or `resolved`. Owners, admins, and security operators can read alerts; auditors cannot.

The `AUTH-001` rule is evaluated during event ingestion. A qualifying alert and its system-attributed audit record are committed atomically with the event. Repeated detections for the same tenant/rule/source-IP fingerprint update the existing alert evidence rather than creating a new row. This is an investigation lead, not a confirmed incident.

### Alert investigation and lifecycle

These routes require `alert.manage`, granted to owners, admins, and security operators. Every successful mutation appends an operator-attributed record to the append-only audit history.

- `POST /v1/alerts/{alert_id}/acknowledge` — transitions an open alert to acknowledged; accepts an optional note.
- `POST /v1/alerts/{alert_id}/assign` — assigns an open or acknowledged alert to an active operator who has an active membership in the same organization.
- `POST /v1/alerts/{alert_id}/notes` — appends an investigation note to an unresolved alert.
- `POST /v1/alerts/{alert_id}/resolve` — resolves an acknowledged alert and requires a 10–2,000 character resolution summary.
- `GET /v1/alerts/{alert_id}/activity` — returns the alert's audit-backed investigation timeline in chronological order; requires `alert.read`.

Alert IDs are always looked up together with the authenticated organization ID. Cross-tenant alerts are indistinguishable from missing alerts (404). Invalid lifecycle transitions return 409. Assignees outside the active tenant membership return 422. Audit history is append-only; notes are never updated in place.

Lifecycle transitions are deliberately constrained: open → acknowledged → resolved. Resolved alerts cannot be reassigned or receive additional notes. A new detection may reopen a resolved alert if subsequent qualifying evidence is observed; this reopening is recorded in the alert's audit trail.

## Incident intelligence

### `GET /v1/incidents?limit=50&offset=0&status=open`

Requires `incident.read`, granted to owners, admins, and security operators.
Returns tenant-scoped incident candidates and the UUIDs of their linked source
alerts. The optional status filter accepts `open`, `investigating`, or
`resolved`.

### `GET /v1/incidents/{incident_id}`

Returns one incident candidate and its source alert references. A missing or
cross-tenant incident returns `404`.

The first correlation rule requires at least two alerts in a rolling 30-minute
window and evidence from at least two distinct agents in the same organization.
It records a low-confidence cluster based only on temporal proximity and agent
diversity. This is not proof of a shared actor, campaign, or causal relationship.
Incident creation and its system audit record occur in the telemetry-ingestion
transaction. Incident alert links enforce organization consistency in the
database.

### `GET /v1/incidents/{incident_id}/timeline?limit=100&offset=0`

Requires `incident.read`. Merges metadata for the incident's linked evidence
events with alert and incident audit activity in chronological order. Event
payloads are deliberately omitted; analyst notes and audit details are included
for investigation context. Missing or cross-tenant incidents return `404`.
Pagination is bounded to 1–100 entries per request.

### Incident investigation and lifecycle

These routes require `incident.manage`, granted to owners, admins, and security
operators. Every successful mutation appends an operator-attributed audit record
to the incident timeline.

- `POST /v1/incidents/{incident_id}/acknowledge` — moves an open incident to
  `investigating`; accepts an optional note.
- `POST /v1/incidents/{incident_id}/assign` — assigns an unresolved incident
  to an active operator with active membership in the same organization.
- `POST /v1/incidents/{incident_id}/notes` — appends an investigation note.
- `POST /v1/incidents/{incident_id}/resolve` — resolves an investigated
  incident and requires a 10–2,000 character resolution summary.

Incident IDs are always looked up with the authenticated organization.
Cross-tenant incidents return `404`; invalid transitions return `409`;
assignees outside the active tenant membership return `422`. The allowed
transition is `open → investigating → resolved`. Resolved incidents cannot
be reassigned or receive new notes. The assignment, lifecycle mutation, and
audit record are committed atomically.

### Human-governed response proposals

The proposal workflow is tenant-scoped and allows only the typed action `agent.revoke`. It requires an active incident, an active same-tenant target agent, a rationale, and a bounded expiry (1–240 minutes). Proposal creation and decisions are audited atomically. Approval requires `remediation.approve`, a different operator from the requester, and an unexpired proposal. Security operators may propose but cannot approve; auditors cannot propose or approve. Approval records intent only and never performs the action.

- `POST /v1/incidents/{incident_id}/response-proposals` — create a proposal; requires `incident.manage`.
- `GET /v1/incidents/{incident_id}/response-proposals` — list proposals for the tenant-scoped incident; requires `incident.read`.
- `POST /v1/response-proposals/{proposal_id}/decision` — approve or reject; requires `remediation.approve`, distinct approver, and an unexpired proposal.

### Response execution dry-run gate

- `POST /v1/response-proposals/{proposal_id}/dry-run` — evaluates execution eligibility without executing. Requires `remediation.approve` and rechecks the evaluating operator's active membership and both approval/action permissions.
- The gate verifies the distinct approval and approver's current active membership, expiry, tenant-scoped incident and agent, unresolved incident state, active target agent, and exact action allowlist.
- The result reports named checks, `eligible`, `mode=dry_run`, and `execution_performed=false`. The evaluation is appended to the audit history; audit persistence failure returns HTTP 503.
- The current policy check is the existing deny-by-default role/permission policy plus the action allowlist; no customer-configurable policy engine exists yet.
- There is no executor. No agent is revoked, isolated, contacted, or otherwise modified by proposal approval or dry-run evaluation. Production remediation, external sandbox validation, rollback, and independent post-action verification remain unimplemented. See [Response execution safety](RESPONSE_EXECUTION_SAFETY.md).\n\n### Isolated response simulation\n\n- `POST /v1/response-proposals/{proposal_id}/simulate` — re-runs the dry-run gate, then applies the typed `agent.revoke` transition to a fresh immutable in-memory fixture only. Requires `remediation.approve`.\n- The response includes `mode=isolated_simulation`, a simulation correlation UUID, before/after fixture state, `simulated`, and the invariant `production_execution_performed=false`.\n- The simulation attempt is appended to the tenant audit history; audit persistence failure returns HTTP 503. An ineligible proposal is audited as blocked and does not produce a state transition.\n- The simulator receives no ORM agent object, credential, database session, cloud SDK, network client, shell, or external connector. The real agent record is read for eligibility and is never modified.\n- This is a deterministic in-process fixture simulation, not a container/VM or security sandbox. It does not prove live revocation behavior or network isolation. See [Isolated response simulation](ISOLATED_RESPONSE_SIMULATION.md).

## Operator audit history

### `GET /v1/audit?limit=50&offset=0`

Requires `audit.read`. Returns audit metadata for the authenticated organization only, ordered newest first. Each item includes audit ID, actor type and ID, action, target ID, details, and creation time.

## Operator telemetry read

### `GET /v1/events?limit=50&offset=0`

Requires `telemetry.read`. Returns event records and payloads for the authenticated organization only, ordered by receipt time newest first. Treat payloads as untrusted customer data; do not expose this endpoint to roles that do not need raw event content.

## Pagination and response behavior

All list/read endpoints accept:
- `limit`: integer from 1 through 100; default 50.
- `offset`: integer greater than or equal to 0; default 0.

Responses contain `items`, `total`, `limit`, and `offset`. Ordering includes a stable UUID tie-breaker. Invalid pagination values return `422`. These endpoints currently use offset pagination; cursor pagination may be preferable for very large or rapidly changing datasets.

Operator endpoints return `401` for missing or invalid credentials, `403` for missing active membership or insufficient permission, and tenant-scoped `404` for missing resources where applicable.

## Data minimization

The API stores submitted event payloads as supplied. Edge connectors remain responsible for local minimization and redaction before submission. Do not send packet captures, credentials, secrets, personal data, or raw customer content unless an explicit approved data policy permits it.

## Current limitations

The foundation does not yet provide:
- Public operator enrollment, interactive login, OIDC, or browser sessions.
- Cursor pagination, query filters, export controls, or field-level redaction for telemetry payloads.
- Per-agent quotas, rate limits, or transport-level body-size limits.
- A replay time window or clock-skew policy beyond event-ID idempotency.
- Customer-configurable schema versions or retention controls.
- mTLS or signed agent payloads. Trusted local operators can rotate active agent credentials with `aegis-admin rotate-agent`; the previous token becomes invalid after commit.


Alert acknowledgement/resolution endpoints, configurable retention, and hardening for concurrent duplicate detections are not yet implemented. The current rule correlates failed-login events by source IP within one organization and a ten-minute window; it is not a general cross-agent correlation engine.
