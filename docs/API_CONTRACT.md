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

All HTTP request bodies are capped at 1 MiB before application parsing. Oversized requests receive HTTP `413`; this limit also applies when a client omits `Content-Length`. The event payload retains its separate 262,144-byte JSON limit.

Authenticated agents are subject to fixed-window quotas applied atomically by Redis across API instances:
- Default: 120 authenticated ingestion requests per agent per minute.
- Default: 10,000 authenticated ingestion requests per agent per 24-hour window.
- Configure with `AEGIS_AGENT_INGEST_PER_MINUTE` and `AEGIS_AGENT_INGEST_PER_DAY`.
- Exceeding either quota returns HTTP `429` with `Retry-After`; the quota key is based on the verified agent UUID.
- Production requires `AEGIS_REDIS_URL`. Redis failures fail closed with HTTP `503`, and readiness checks Redis connectivity.
- Local development without Redis uses a process-local fallback, which is not suitable for multi-worker or production deployments.


### `POST /v1/events`

The endpoint accepts an event from an authenticated agent and derives the organization from that agent record. Organization IDs are not accepted in the event body.

The authenticated agent is subject to two fixed-window quotas, applied atomically by Redis across API instances:

- Default: 120 accepted ingestion attempts per agent per minute.
- Default: 10,000 accepted ingestion attempts per agent per 24-hour window.
- Configure with `AEGIS_AGENT_INGEST_PER_MINUTE` and `AEGIS_AGENT_INGEST_PER_DAY`.
- Exceeding either quota returns HTTP `429` with a `Retry-After` header.
- Invalid credentials are rejected before quota accounting. Quota keys use the verified agent UUID, never a caller-supplied identity.
- In production, `AEGIS_REDIS_URL` is mandatory. Redis errors fail closed with HTTP `503`; readiness also checks Redis connectivity.
- Local development without Redis uses a process-local fallback only. It is not suitable for multiple workers or production.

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

