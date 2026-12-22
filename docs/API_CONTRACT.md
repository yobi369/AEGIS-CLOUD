# AEGIS CLOUD API contract — v1

**Status:** Implemented foundation contract; not a production certification.

## Authentication and tenant selection

Agent ingestion requires an agent bearer token and a signature over the exact raw request body. Each registered agent signing key has a server-stored algorithm identifier; verification dispatches only from that stored identifier, never from a client-controlled algorithm header. The supported server verification profiles are `ed25519` and `ecdsa-p256-sha256`. The signing private key is issued once through the trusted local provisioning CLI; only the public key and algorithm identifier are stored by AEGIS.

Operator endpoints require an operator bearer token and an explicit tenant selector:

```http
Authorization: Bearer <operator-token>
X-AEGIS-Organization: <organization-uuid>
```

The server verifies the operator token, active organization, and active membership. The role is derived from persisted membership, never from request input. The selected-organization header is only a selector; membership lookup proves authorization.

Agent and operator credentials are stored as SHA-256 digests and are not interchangeable. Credential plaintext is shown once by trusted local provisioning commands.

## Device-attestation challenge lifecycle

### `POST /v1/attestation/challenges`

Requires an active agent bearer token. The request body contains one allowlisted purpose:

```json
{"purpose":"device_enrollment"}
```

Supported purposes are `device_enrollment` and `signing_key_rotation`. The server derives the agent identity from the bearer credential; callers cannot select an agent or tenant. A successful response contains a random 256-bit challenge, challenge UUID, purpose, and expiry. The raw challenge is returned once and only its SHA-256 digest is persisted. Challenges expire after 120 seconds and are bound to the authenticated agent and purpose. Expired records for that agent are cleaned when a new challenge is issued.

The internal consumption primitive performs one conditional database UPDATE requiring the challenge ID, agent ID, digest, purpose, unexpired timestamp, and `consumed_at IS NULL` to match. This makes consumption single-use under concurrent requests. A mismatch, expiry, or replay returns false; database errors propagate so the caller must fail closed. A future attestation verifier must validate evidence, trust chain, revocation, device claims, and policy before invoking consumption.

**Important boundary:** this milestone issues and protects challenges; it does not verify TPM quotes, endorsement certificates, HSM evidence, firmware measurements, or hardware-backed key properties. There is deliberately no public challenge-consumption endpoint. The internal consumption primitive must only be called by a trusted verifier after successful evidence validation. Challenge issuance is covered by the existing global API peer-IP rate limit; a dedicated per-agent attestation issuance quota remains a hardening item before production exposure.

## Agent and tenant telemetry ingestion

All HTTP request bodies are capped at 1 MiB before application parsing. Oversized requests receive HTTP `413`; this also applies when a client omits `Content-Length`. The event payload retains its separate 262,144-byte JSON limit. Event timestamps must also fall within the configured freshness window: 24 hours old by default, with up to 5 minutes of future clock skew.

### `POST /v1/events`

Required headers in addition to `Authorization: Bearer <agent-token>`:

- `X-AEGIS-Key-Id`: current signing-key UUID returned by local provisioning.
- `X-AEGIS-Timestamp`: Unix timestamp in seconds; must be within ±300 seconds of server time.
- `X-AEGIS-Nonce`: unique URL-safe random value (16–128 characters).
- `X-AEGIS-Signature`: canonical unpadded Base64URL signature for the registered key algorithm (Ed25519: 64 bytes; P-256: 64-byte IEEE P1363 `r||s`, low-S canonical form).

The signature covers this exact UTF-8 byte sequence, including newline separators, followed by the exact raw HTTP body:

```text
AEGIS-EVENT-V1\n
<key-id>\n
<timestamp>\n
<nonce>\n
<raw-request-body>
```

The server verifies the signature against the public key and algorithm registered to the authenticated agent and active key ID. Unknown or unsupported registered algorithms fail closed; clients cannot request an algorithm or trigger a downgrade. P-256 public keys use a 65-byte uncompressed SEC1 point encoded as canonical unpadded Base64URL. P-256 signatures use SHA-256 ECDSA in fixed-width IEEE P1363 `r||s` form; high-S signatures are rejected. Agent-side P-256 provisioning and signing are available through the trusted local CLI and OS-keyring provider. Provisioning explicitly selects `ecdsa-p256-sha256`; existing agents default to Ed25519 unless an operator deliberately selects P-256. It reserves a SHA-256 hash of the nonce in the database; reuse returns HTTP `409`. Nonce records expire after 10 minutes and expired records are cleaned during ingestion. Invalid/missing signatures or timestamps return HTTP `401`. Key rotation immediately invalidates the previous signing key. The private key is never stored by the service and must be protected by the agent.

The endpoint accepts an event from an authenticated agent and derives the organization from that agent record. Organization IDs are not accepted in the event body.

Atomic Redis fixed-window quotas are applied to both the verified agent and its organization across API instances:

| Scope | Default minute limit | Default 24-hour limit |
|---|---:|---:|
| Individual agent | 120 | 10,000 |
| Entire tenant (all agents combined) | 1,000 | 50,000 |

Configure these values with `AEGIS_AGENT_INGEST_PER_MINUTE`, `AEGIS_AGENT_INGEST_PER_DAY`, `AEGIS_TENANT_INGEST_PER_MINUTE`, and `AEGIS_TENANT_INGEST_PER_DAY`. The Redis Lua operation evaluates all applicable counters atomically. Tenant-scoped keys share a Redis Cluster hash slot.

Exceeding an agent or tenant quota returns HTTP `429` with `Retry-After`. Invalid credentials are rejected before quota accounting. Quota identity is derived from the authenticated agent record, never caller-supplied fields.

In production, `AEGIS_REDIS_URL` is mandatory and must use TLS (`rediss://`). Redis failures fail closed with HTTP `503`; readiness checks Redis connectivity. Local development without Redis uses process-local counters, which are not suitable for multi-worker or production deployments.

Events outside the event freshness window return HTTP `422` and are not persisted or audited. Accepted requests return HTTP `202`. A repeated event ID or replayed nonce returns `409`. Missing or invalid bearer credentials/signatures return `401`; invalid schemas return `422`.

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
- `occurred_at` must include a timezone and be no older than `AEGIS_EVENT_MAX_AGE_SECONDS` (default 86,400 seconds) or farther in the future than `AEGIS_EVENT_MAX_FUTURE_SKEW_SECONDS` (default 300 seconds).
- `payload` must be a JSON object whose serialized UTF-8 representation is no larger than 262,144 bytes.
- Unknown top-level fields are rejected.

The event row and corresponding audit row are written in the same transaction. A failed audit write prevents event acceptance.

## Global API request limiting

All HTTP API paths other than `/health` and `/ready` are subject to a shared Redis fixed-window limit of 600 requests per network peer IP per minute by default. Configure with `AEGIS_API_IP_PER_MINUTE`. Requests over the limit receive HTTP `429` with `Retry-After`. Redis errors fail closed with HTTP `503`.

The API hashes peer IP addresses before using them as Redis keys. It deliberately does not trust `X-Forwarded-For` or other caller-controlled forwarding headers. When deployed behind a reverse proxy or load balancer, the API sees the proxy's network address; configure equivalent client-IP limiting at the trusted ingress layer or use a deployment where the API receives the client peer address directly. Do not enable trust in forwarding headers without an explicit trusted-proxy boundary.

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
