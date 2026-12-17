# Foundation operations

This guide is for local development and trusted operator environments only. Do not run provisioning commands in an untrusted shell or paste bearer tokens into tickets, chat, source control, or logs.

## 1. Install

```bash
python -m pip install -e ".[dev]"
cp .env.example .env
```

Configure `AEGIS_DATABASE_URL`. SQLite is for local development and tests. Production configuration requires an explicit `postgresql+psycopg://` URL and verified TLS.

## 2. Apply migrations

```bash
alembic upgrade head
```

The API readiness endpoint verifies database connectivity. It does not currently verify migration drift or the presence of every expected schema object.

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

## 8. Rotate an operator credential

```bash
aegis-admin rotate-operator --operator-id <OPERATOR_UUID>
```

Rotation atomically replaces the token digest while preserving the operator identity and organization memberships. The previous token stops authenticating after commit; the replacement is printed once. Rotation is refused for inactive or revoked operators.

## 9. Revoke an operator credential

```bash
aegis-admin revoke-operator --operator-id <OPERATOR_UUID>
```

Revocation sets the operator inactive and records its revocation timestamp. It is safe to repeat. All operator API authentication using that identity is rejected immediately after commit.

## 10. Run the API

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

## Run the Linux broker admission service

The optional `aegis-broker` process is a separate, unprivileged admission
service. It authenticates the API peer with Linux `SO_PEERCRED`, validates the
signed request and current human approval against PostgreSQL, commits the
authorization nonce and job reservation, then acknowledges the durable job ID.
It does not dispatch work, launch Firecracker, modify the host, or perform
privileged operations.

Install the project on a supported Linux host and configure the same
`AEGIS_DATABASE_URL` production PostgreSQL connection requirements as the API.
The service additionally requires:

- `AEGIS_BROKER_SOCKET_PATH`: absolute Unix socket path under an existing,
  root- or service-owned directory that is not group/world writable.
- `AEGIS_BROKER_EXPECTED_UID`: exact numeric UID of the API process allowed to
  submit broker requests.
- `AEGIS_BROKER_ALLOWED_GIDS`: optional comma-separated peer GID allowlist.
- `AEGIS_BROKER_EXPECTED_AUDIENCE`: defaults to `aegis-host-broker`.
- `AEGIS_BROKER_POLICY_VERSION`: defaults to `policy-v1`; it must match the
  currently enforced proposal policy.
- `AEGIS_BROKER_MAX_WORKERS`: bounded concurrent handlers, default 4, maximum 32.
- `AEGIS_BROKER_CLIENT_TIMEOUT_SECONDS`: per-client read/write bound, default 5.

Run from a trusted service manager:

```bash
AEGIS_ENVIRONMENT=production \
AEGIS_BROKER_SOCKET_PATH=/run/aegis-broker/broker.sock \
AEGIS_BROKER_EXPECTED_UID=10002 \
aegis-broker
```

The broker process must run as a dedicated non-root account with no Linux
capabilities. Grant the API account access to the socket through a dedicated
group; do not broaden socket permissions. SIGTERM/SIGINT stop new accepts and
drain already accepted handlers. The bounded worker pool does not queue an
unlimited number of application tasks.

Before binding the socket, `aegis-broker` acquires a PostgreSQL session-level
advisory singleton lock and pins its backend PID. It checks that database
session on each accept-loop pass and stops if the connection is lost or
transparently reconnected. This prevents two broker admission processes sharing
the same database from running concurrently.

The service then performs a read-only startup scan of durable broker jobs. It
refuses to start if any job is in `starting`, `running`, `terminating`, or
`indeterminate`, or if any job has a committed dispatch-intent event (including
a terminal job that still lacks an independent reconciliation workflow). This
is deliberately fail-closed: an operator must investigate and reconcile the
affected jobs through a separately reviewed process. The scan does not inspect
host resources, clear job state, or authorize execution. The advisory lock
fences this service against other instances using the same PostgreSQL database;
it is not a maintenance lock shared with independent executors or other
databases.

The API-side `aegis_cloud.linux_broker_ipc_client.submit_broker_request` helper
requires the expected broker service UID (`expected_broker_uid`) and optionally
an allowed broker GID set. It authenticates the server with Linux `SO_PEERCRED`
before sending request bytes. It validates the bounded acknowledgement and
cross-checks successful receipts against the committed PostgreSQL reservation.
After an uncertain write/read outcome, it checks the durable tenant-scoped
idempotency key in a fresh database session and compares the canonical request
fingerprint. A matching record returns the existing job receipt; a missing
record or unavailable database raises `BrokerDeliveryUnknown`. The helper
never retries admission or consumes another nonce. Even an explicit broker
rejection is checked against PostgreSQL first, because the database may have
committed even if the broker lost its commit acknowledgement; only a missing
matching reservation is treated as a definitive rejection. Database lookup
failure leaves the delivery outcome unknown. Connection failure before sending
is reported separately. A timeout is not permission to resubmit a host action.
No host execution is performed by this service.

To inspect why startup is blocked without starting the daemon, run
`AEGIS_ENVIRONMENT=production aegis-broker-recovery-check` with the same
PostgreSQL configuration. It emits a JSON report containing the affected job
IDs, tenant IDs, states, and blocking reasons. Exit code `0` means the scan is
clear, `2` means operator recovery review is required, and `1` means the scan
could not be completed. This command is read-only and never probes or modifies
host resources. For every blocked job it also recomputes the persisted evidence
hash chain and reports `valid`, `empty`, `invalid`, or `unavailable`, including the first
broken sequence when detected. A valid chain proves internal consistency only;
it does not authenticate the evidence source or prove host state.

A systemd example is provided at
`deploy/systemd/aegis-host-broker.service`. It is a deployment template, not
evidence that a production host, database role, socket group, or systemd
sandbox has been provisioned or verified.

## Operational caveats

- The current agent issuance command is a local operator utility, not a remotely exposed enrollment API.
- Agent credential lifecycle operations and operator token rotation/revocation are available only through trusted local CLI commands; there is no public operator token-management endpoint.
- Audit records are transactionally coupled to event acceptance but are not tamper-proof.
- Production PostgreSQL, TLS termination, secrets management, backups, monitoring, quotas, and retention must be configured and independently tested before any real deployment.

## Request-size boundary

The API applies a streaming 1 MiB HTTP request-body limit before route parsing.
Requests with a declared or streamed body larger than this limit are rejected
with HTTP 413. The telemetry event schema applies its own smaller 256 KiB
payload limit. These limits reduce oversized-body exposure; they are not rate
limits, tenant quotas, or a substitute for upstream connection/time limits.


Production database URLs must use the `postgresql+psycopg://` driver and an explicit
TLS mode of `sslmode=require`, `verify-ca`, or preferably `verify-full`.
Prefer certificate and hostname verification (`verify-full`) with the provider's
CA chain configured. A PostgreSQL URL without an accepted TLS mode is rejected
during production settings validation.
