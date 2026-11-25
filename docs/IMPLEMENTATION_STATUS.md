# Implementation status

**Release line:** v0.1 foundation  
**Status:** In progress — not production-ready

## Implemented on the secure service foundation branch

- [x] Python package, FastAPI application factory, and typed environment configuration.
- [x] Liveness endpoint and database-connectivity readiness check.
- [x] Baseline HTTP security headers.
- [x] SQLAlchemy persistence models for organizations, operators, organization memberships, agents, telemetry events, and audit records.
- [x] Alembic migrations for tenant/telemetry and operator/membership schemas.
- [x] High-entropy agent bearer credentials; only SHA-256 token hashes are persisted.
- [x] Agent authentication checks credential validity, revocation, and organization activation.
- [x] Tenant identity is derived from the authenticated agent, never accepted from event input.
- [x] Version-1 event envelope with timezone validation, strict fields, and a bounded payload.
- [x] Trusted local CLI for organization creation, one-time agent credential issuance, credential rotation, and credential revocation.
- [x] Trusted local operator provisioning with one-time token display, hashed credential storage, and atomic organization membership creation.
- [x] Deny-by-default operator role/permission policy module and permission-matrix tests.
- [x] Durable operator identity and organization-membership schema, with database constraints for unique email, tenant membership, and allowed roles.
- [x] Operator authorization model documentation.
- [x] Event acceptance and its audit record are committed in one database transaction.
- [x] Per-agent event idempotency constraint and duplicate rejection.
- [x] Automated tests for authentication, tenant attribution, tenant override rejection, duplicate events, revoked credentials, token hashing, authorization policy, and operator membership constraints.
- [x] GitHub Actions quality workflow for Python 3.11 and 3.12.
- [x] PostgreSQL 16 migration verification and automated test execution in CI on Python 3.11 and 3.12 (latest operator schema and provisioning changes are awaiting CI).

## Not implemented or not yet verified

- [ ] Operator API authentication dependency, revocation/rotation workflow, and secure onboarding. Local operator credential issuance is implemented; request-time authentication is not.
- [ ] Organization-scoped membership lookup and RBAC enforcement at API/service boundaries.
- [ ] Audit attribution for privileged actions using verified operator identities.
- [ ] Remote administrative credential API and managed remote key rotation workflow.
- [ ] Production PostgreSQL deployment, backup, restore, and operational failover verification.
- [x] PostgreSQL trigger rejects UPDATE and DELETE against audit records for ordinary database roles.
- [ ] Tamper-evident hash chaining, external audit export, and independently controlled audit storage.
- [ ] Rate limits, quotas, request-body transport limits, and retention/deletion policies.
- [ ] Event read APIs and tenant-scoped repository authorization tests.
- [ ] Edge-agent signing/mTLS, replay windows, and clock-skew policy.
- [ ] PacketWhisperer adapter.

Operator records and organization memberships are persisted, and operator credentials can be provisioned only through the trusted local CLI. No public operator login or enrollment route exists. The role policy module denies unknown roles and permissions; it does not authenticate operators or enforce membership on API routes by itself. Do not describe AEGIS CLOUD as having end-to-end RBAC until verified identity, active membership, tenant scope, and enforcement are implemented and tested.

Agent credential issuance and rotation remain trusted local operator commands, not public enrollment endpoints. Do not expose credential issuance directly or issue customer credentials until an authenticated administrative provisioning workflow exists.

Audit records are transactionally written and PostgreSQL UPDATE/DELETE operations are blocked by a trigger for ordinary roles; privileged database owners can still bypass this safeguard. Hash chaining, externally anchored checkpoints, restricted database roles, and independent audit export remain future work. Do not deploy this foundation as a production security service.
