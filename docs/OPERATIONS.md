# Foundation operations

This guide is for local development and trusted operator environments only. Do not run provisioning commands in an untrusted shell or paste bearer tokens into tickets, chat, source control, or logs.

## 1. Install

```bash
python -m pip install -e ".[dev]"
cp .env.example .env
```

Configure `AEGIS_DATABASE_URL`. SQLite is for local development and tests. Configure `AEGIS_REDIS_URL` to a shared Redis-compatible service for production; use a TLS Redis URL (`rediss://`) and credentials from the deployment secret manager. Production configuration requires a `postgresql+psycopg://` URL with `sslmode=require`, `sslmode=verify-ca`, or preferably `sslmode=verify-full`. For `verify-ca` and `verify-full`, configure the appropriate trusted CA certificate using the PostgreSQL driver's supported connection options.

## 2. Apply migrations

```bash
alembic upgrade head
```

The API readiness endpoint verifies database and Redis connectivity. It does not currently verify migration drift or the presence of every expected schema object.

## Agent ingestion quotas

The default quotas are 120 requests per agent per minute and 10,000 per agent per 24-hour fixed window. Configure `AEGIS_AGENT_INGEST_PER_MINUTE` and `AEGIS_AGENT_INGEST_PER_DAY`. Requests exceeding a quota receive HTTP 429 and a `Retry-After` header. Redis performs atomic shared accounting across API instances. Redis errors fail closed with HTTP 503. Local development may omit Redis and then uses a process-local limiter; do not use that fallback with multiple workers or in production.

## 3. Create an organization

```bash
aegis-admin create-org --name "Example Organization"
```

The command prints the new organization UUID.

## 4. Provision an operator (trusted local bootstrap)

Only run this command from a trusted host with direct database access. It creates the operator identity and organization membership in one transaction; there is no public enrollment endpoint.

```bash
aegis-admin create-operator \
  --organization-id <ORGANIZATION_UUID> \
  --email "security@example.com" \
  --display-name "Security Operator" \
  --role security_operator
```

Allowed roles are `owner`, `admin`, `security_operator`, and `auditor`. The command normalizes the email address, requires an active organization, rejects duplicate operator email addresses, stores only a SHA-256 digest of a high-entropy token, and prints the plaintext token once. Deliver it through an approved secret channel. The token authenticates operator endpoints only when the operator has an active membership in the organization selected by `X-AEGIS-Organization` and the membership role grants the requested permission.

## 5. Issue an agent credential

```bash
aegis-admin issue-agent --organization-id <ORGANIZATION_UUID> --name "edge-site-01"
```

The command prints a JSON object containing the agent ID, organization ID, and bearer token. The plaintext token is shown once and is not stored by the service. Transfer it to the agent through an approved secret-delivery mechanism and store it in a secret manager or protected local secret store.

If the output is lost, rotate the active credential or revoke and re-enroll the agent; do not attempt to recover the original token from the database.

## 6. Rotate an agent credential

```bash
aegis-admin rotate-agent --agent-id <AGENT_UUID>
```

Rotation atomically replaces the stored token digest. The old token stops authenticating after commit, and the new plaintext token is printed once. Deliver it through an approved secret channel. Rotation is not available for revoked agents or agents belonging to inactive organizations.

## 7. Revoke an agent credential

```bash
aegis-admin revoke-agent --agent-id <AGENT_UUID>
```

Revocation is idempotent. Once revoked, the agent token is rejected by the API. This command requires trusted local database access.

## 8. Rotate an operator credential\n\n```bash\naegis-admin rotate-operator --operator-id <OPERATOR_UUID>\n```\n\nRotation atomically replaces the token digest while preserving the operator identity and organization memberships. The previous token stops authenticating after commit; the replacement is printed once. Rotation is refused for inactive or revoked operators.\n\n## 9. Revoke an operator credential\n\n```bash\naegis-admin revoke-operator --operator-id <OPERATOR_UUID>\n```\n\nRevocation sets the operator inactive and records its revocation timestamp. It is safe to repeat. All operator API authentication using that identity is rejected immediately after commit.\n\n## 10. Run the API

```bash
uvicorn aegis_cloud.main:app --host 127.0.0.1 --port 8000
```

The local API documentation is available at `/docs` outside production mode. Liveness is `/health`; database connectivity is checked by `/ready`.

## 11. Send a test event

```bash
curl --fail-with-body http://127.0.0.1:8000/v1/events \
  -H "Authorization: Bearer <AGENT_TOKEN>" \
  -H "Content-Type: application/json" \
  --data '{
    "event_id": "d6b7a8a0-32d8-4b9c-bf5e-6b1c4d2a2a01",
    "schema_version": 1,
    "event_type": "network.flow.observed",
    "occurred_at": "2026-11-25T08:30:00Z",
    "payload": {"source": "local-test"}
  }'
```

Do not use real customer telemetry during this foundation stage.

## Operational caveats

- The current agent issuance command is a local operator utility, not a remotely exposed enrollment API.
- Agent credential lifecycle operations and operator token rotation/revocation are available only through trusted local CLI commands; there is no public operator token-management endpoint.
- Audit records are transactionally coupled to event acceptance but are not tamper-proof.
- Production PostgreSQL, TLS termination, shared Redis, secrets management, backups, monitoring, quota sizing, and retention must be configured and independently tested before any real deployment.
