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
- [x] Trusted local CLI for organization creation, one-time agent credential issuance, and credential revocation.
- [x] Operator and API contract documentation.
- [x] Event acceptance and its audit record are committed in one database transaction.
- [x] Per-agent event idempotency constraint and duplicate rejection.
- [x] Automated tests for authentication, tenant attribution, tenant override rejection, duplicate events, revoked credentials, token hashing, and database-enforced tenant constraints.
- [x] GitHub Actions quality workflow for Python 3.11 and 3.12.
- [x] PostgreSQL 16 migration and full automated test execution in CI on both Python versions (12 tests passed per version).

## Not implemented or not yet verified

- [ ] Organization/user administration and secure operator onboarding.
- [ ] Remote administrative credential API and key rotation workflow.
- [ ] User identity federation, memberships, and role-based authorization.
- [ ] Production PostgreSQL deployment, backup, restore, and operational failover verification.
- [ ] Database-enforced append-only audit protection, tamper evidence, and external audit export.
- [ ] Rate limits, quotas, request-body transport limits, and retention/deletion policies.
- [ ] Event read APIs and tenant-scoped repository authorization tests.
- [ ] Edge-agent signing/mTLS, replay windows, and clock-skew policy.
- [ ] PacketWhisperer adapter.

The credential issuance helper is an internal building block, not a public enrollment endpoint. Do not expose it directly or issue customer credentials until an authenticated administrative provisioning workflow exists. Audit records are transactionally written but are not yet tamper-proof or append-only at the database permission layer.

The current test suite uses SQLite for fast isolated tests. PostgreSQL production behavior still requires dedicated integration testing. Do not deploy this foundation as a production security service.
