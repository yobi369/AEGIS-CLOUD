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

## API abuse protection and quotas

Production requires a shared Redis-compatible backend over TLS (`rediss://`). Per-agent defaults are 120 requests/minute and 10,000 per 24 hours. Per-tenant aggregate defaults are 1,000 requests/minute and 50,000 per 24 hours across all agents. Configure them with `AEGIS_AGENT_INGEST_PER_MINUTE`, `AEGIS_AGENT_INGEST_PER_DAY`, `AEGIS_TENANT_INGEST_PER_MINUTE`, and `AEGIS_TENANT_INGEST_PER_DAY`. Event timestamps are accepted up to 24 hours old and 5 minutes ahead by default; configure `AEGIS_EVENT_MAX_AGE_SECONDS` and `AEGIS_EVENT_MAX_FUTURE_SKEW_SECONDS` to match edge buffering and clock-synchronization policy. Events outside the window receive HTTP 422 and are not stored.

A global API request limit defaults to 600 requests per network peer IP per minute; configure with `AEGIS_API_IP_PER_MINUTE`. Requests exceeding any applicable limit receive HTTP 429 and a `Retry-After` header. Redis errors fail closed with HTTP 503. The local development fallback is process-local and is not suitable for multiple workers or production.

The API hashes IP addresses before storing limiter keys and does not trust forwarded-IP headers. Behind a reverse proxy or load balancer, the API sees the proxy's peer address. Apply end-client IP limiting at the trusted ingress layer; do not trust `X-Forwarded-For` unless a narrowly defined trusted-proxy boundary has been implemented. Health and readiness probes are exempt from the global IP limiter so infrastructure checks remain available during an abuse event.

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

The command prints a JSON object containing the agent ID, organization ID, bearer token, signing-key ID, and Ed25519 signing private key. Both secrets are shown once; only the bearer-token digest and signing public key are stored by the service. Transfer them to the agent through an approved secret-delivery mechanism and protect the private key in a secret manager or hardware-backed store.

If the output is lost, rotate the active credential or revoke and re-enroll the agent; do not attempt to recover the original token or private signing key from the database. Agents created before signing-key support must be upgraded with `aegis-admin rotate-agent-signing-key --agent-id <AGENT_UUID>` before they can submit telemetry.

## 6. Rotate an agent credential

```bash
aegis-admin rotate-agent --agent-id <AGENT_UUID>
```

Rotation atomically replaces the stored token digest. The old token stops authenticating after commit, and the new plaintext token is printed once. Deliver it through an approved secret channel. Rotation is not available for revoked agents or agents belonging to inactive organizations.

## 7. Rotate an agent signing key

```bash
aegis-admin rotate-agent-signing-key --agent-id <AGENT_UUID>
```

This replaces the active Ed25519 public key and returns the new key ID and private key once. The previous key stops verifying signatures immediately after commit. Reconfigure the agent securely; requests signed with its old key are rejected. This operation is separate from bearer-token rotation.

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

## 11. Signed event client requirement

The previous unsigned `curl` example is intentionally removed. Event producers must sign the exact serialized request body using Ed25519 and send the four `X-AEGIS-*` headers described in [the API contract](API_CONTRACT.md). Do not send unsigned telemetry; do not put signing private keys in shell history, source control, tickets, or logs.

## Operational caveats

- The current agent issuance command is a local operator utility, not a remotely exposed enrollment API.
- Agent credential lifecycle operations and operator token rotation/revocation are available only through trusted local CLI commands; there is no public operator token-management endpoint.
- Audit records are transactionally coupled to event acceptance but are not tamper-proof.
- Production PostgreSQL, TLS termination, shared Redis, secrets management, backups, monitoring, quota sizing, and retention must be configured and independently tested before any real deployment.
