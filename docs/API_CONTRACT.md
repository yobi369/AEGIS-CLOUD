# Telemetry API contract — v1

**Status:** Implemented foundation contract; not a production certification.

## Authentication

The endpoint requires an agent bearer token:

```http
Authorization: Bearer <agent-token>
```

Tokens are generated only through the trusted local `aegis-admin issue-agent` command. The plaintext token is displayed once; the database stores only its SHA-256 digest. Revoked agents and agents belonging to inactive organizations are rejected.

The organization ID is not accepted from the event body. The service resolves the organization from the authenticated agent record.

## Endpoint

`POST /v1/events`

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

The event row and corresponding audit row are written in the same transaction. A failed audit write therefore prevents event acceptance.

## Operator agent revocation\n\n`DELETE /v1/agents/{agent_id}` requires an operator bearer token and an explicit tenant selector:\n\n```http\nAuthorization: Bearer <operator-token>\nX-AEGIS-Organization: <organization-uuid>\n```\n\nThe server resolves the operator and active membership from persisted records, derives the role from that membership, and requires `agent.revoke`. The target lookup is scoped to the authenticated organization; a missing or cross-tenant agent returns `404`. An already-revoked agent returns `409`. A successful revocation returns `200` with the agent UUID and `revoked: true`. The mutation and operator-attributed audit record commit atomically. No credential or token hash is returned.\n\n## Data minimization

The API stores the submitted payload as supplied. Edge connectors remain responsible for local minimization and redaction before submission. Do not send packet captures, credentials, secrets, personal data, or raw customer content unless an explicit approved data policy permits it.

## Current limitations

The current contract does not yet provide:
- User sessions, OIDC, organization membership, or role-based access.
- Event query/list endpoints.
- Per-agent quotas, rate limits, or transport-level body-size limits.
- A replay time window or clock-skew policy beyond event-ID idempotency.
- Customer-configurable schema versions or retention controls.
- mTLS, signed payloads, or remote key rotation. Trusted local operators can replace an active agent token with `aegis-admin rotate-agent`; the previous token becomes invalid when the database transaction commits.
