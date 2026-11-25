# Implementation status

**Release line:** v0.1 foundation  
**Status:** In progress — not production-ready

## Implemented on the secure service foundation branch

- [x] Python package, FastAPI application factory, and typed environment configuration.
- [x] Liveness endpoint and database-connectivity readiness check.
- [x] Baseline HTTP security headers.
- [x] SQLAlchemy persistence models for organizations, agents, telemetry events, and audit records.
- [x] Alembic migration for the initial tenant and event schema.
- [x] High-entropy agent bearer credentials; only SHA-256 token hashes are persisted.
- [x] Authentication checks credential validity, revocation, and organization activation.
- [x] Tenant identity is derived from the authenticated agent, never accepted from event input.
- [x] Version-1 event envelope with timezone validation, strict fields, and a bounded payload.
- [x] Trusted local CLI for organization creation, one-time agent credential issuance, credential rotation, and credential revocation.
- [x] Operator and API contract documentation.
- [x] Event acceptance and its audit record are committed in one database transaction.
- [x] Per-agent event idempotency constraint and duplicate rejection.
- [x] Automated tests for authentication, tenant attribution, tenant override rejection, duplicate events, revoked credentials, token hashing, and database-enforced tenant constraints.
- [x] GitHub Actions quality workflow for Python 3.11 and 3.12.
- [ ] PostgreSQL 16 migration and full automated test execution in CI on both Python versions (latest audit-trigger changes awaiting green CI).

## Not implemented or not yet verified

- [ ] Organization/user administration and secure operator onboarding.
- [ ] Remote administrative credential API and managed remote key rotation workflow.
- [ ] User identity federation, memberships, and role-based authorization.
- [ ] Production PostgreSQL deployment, backup, restore, and operational failover verification.
- [x] PostgreSQL trigger rejects UPDATE and DELETE against audit records for ordinary database roles.
- [ ] Tamper-evident hash chaining, external audit export, and independently controlled audit storage.
- [ ] Rate limits, quotas, request-body transport limits, and retention/deletion policies.
- [ ] Event read APIs and tenant-scoped repository authorization tests.
- [ ] Edge-agent signing/mTLS, replay windows, and clock-skew policy.
- [ ] PacketWhisperer adapter.

Credential issuance and rotation remain trusted local operator commands, not public enrollment endpoints. Rotation replaces the token digest in one transaction, immediately invalidating the old token after commit. The credential issuance helper is an internal building block, not a public enrollment endpoint. Do not expose it directly or issue customer credentials until an authenticated administrative provisioning workflow exists. Audit records are transactionally written and PostgreSQL UPDATE/DELETE operations are blocked by a trigger for ordinary roles; privileged database owners can still bypass this safeguard.

The PostgreSQL migration installs a row-level trigger that rejects UPDATE and DELETE on audit records. The PostgreSQL test fixture installs the same guard when constructing isolated test schemas, and integration tests exercise both mutation paths. This is defense in depth against ordinary application-role mistakes, not protection against a database owner/superuser who can alter triggers or rewrite storage. Hash chaining, externally anchored checkpoints, restricted database roles, and independent audit export remain future work. Do not deploy this foundation as a production security service.
