# Production deployment boundary

This container packages only the AEGIS API/control plane. It is deliberately
non-privileged and does not contain or start a host broker, Firecracker VMM,
jailer, recovery worker, or host mutation helper.

## Build

```sh
docker build --pull -t aegis-cloud-api:local .
```

The image defaults to `AEGIS_ENVIRONMENT=production`. It will fail during
startup if a valid PostgreSQL psycopg URL with TLS is not supplied. It runs as
UID/GID 10001, exposes port 8000, has a liveness health check, and uses one
Uvicorn worker per container. Scale with multiple containers behind a trusted
TLS reverse proxy rather than forking a pre-created SQLAlchemy engine.

## Required deployment configuration

Set `AEGIS_DATABASE_URL` through the deployment platform's secret manager. Set `AEGIS_ALLOWED_HOSTS` to a JSON array of exact public API hostnames (and only the internal health-check hostname if required); production startup rejects an empty or wildcard allowlist.
Use a managed PostgreSQL service with TLS certificate verification, for example
`sslmode=verify-full` and an explicitly provisioned CA certificate path.
Never commit database URLs, passwords, private keys, or tokens to the repository
or bake them into image layers.

Run database migrations as a separately controlled release step using the same
image and environment:

```sh
alembic upgrade head
```

Do not run migrations automatically in every API container startup. Coordinate
schema changes with backups, a reviewed rollback plan, and the migration verifier
used by CI. The production /ready endpoint compares the database's Alembic heads
with the packaged migration heads and returns 503 until the release migration is
complete; only route traffic to instances that report ready.

## Container runtime restrictions

Run behind a TLS-terminating reverse proxy with host allowlisting, request-rate
limits, connection/request timeouts, and bounded upstream body sizes. Bind the
container port only to the private interface or internal container network.
Do not expose the API directly to the public internet without that edge layer.

Recommended Docker runtime controls:

- `--read-only` root filesystem
- `--tmpfs /tmp:rw,noexec,nosuid,size=16m`
- `--cap-drop=ALL`
- `--security-opt=no-new-privileges`
- bounded memory, CPU, process count, and file descriptors
- no host PID/network namespaces, no Docker socket, no host mounts, and no
  privileged mode
- secrets mounted at runtime only when a provider requires certificate files

The application does not trust arbitrary forwarded headers. Configure the
reverse proxy and trusted-proxy behavior explicitly before relying on client
IP attribution or secure-scheme inference.

## Operational readiness still required

This image is a deployable API packaging baseline, not a production security
certification. Before handling customer data, complete:

1. Secret-manager integration and tested rotation for database credentials.
2. External rate limiting and abuse controls at the trusted edge.
3. Database backup/restore drills, retention, monitoring, alerting, and
   connection-capacity sizing.
4. Centralized redacted logs, metrics, tracing, and incident response runbooks.
5. Independent privacy, threat-model, and penetration reviews.
6. Production KMS/HSM key custody and external WORM checkpoint archive adapters.
7. A separately designed, independently verified host runtime and broker.
   The API container must never receive KVM access or host privileges.

No Firecracker or host execution is enabled by this deployment artifact.
