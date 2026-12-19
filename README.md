# AEGIS CLOUD

**A cloud-agnostic, privacy-first cyber resilience platform for distributed infrastructure.**

AEGIS CLOUD is an early-stage engineering platform intended to connect network observation, evidence-grounded investigation, temporal correlation, isolated validation, and human-authorized remediation across independently operated environments.

The project is being developed incrementally. Its initial releases prioritize secure foundations, explicit trust boundaries, reproducible tests, and honest capability reporting over claims of autonomous protection.

## Project principles

- **Tenant isolation by default:** one organization must never access another organization's private telemetry or evidence.
- **Local-first collection:** sensitive raw telemetry remains within its originating environment unless an explicit, authorized sharing policy permits otherwise.
- **Evidence-grounded analysis:** every finding should retain provenance, timestamps, and references to supporting observations.
- **Human-authorized changes:** production remediation requires explicit policy checks and an authorized human approval.
- **Cloud portability:** avoid unnecessary dependence on a single cloud provider.
- **Fail safely:** unavailable identity, policy, audit, or verification services must not silently authorize privileged actions.
- **Verifiable engineering:** tests, CI results, threat models, and release notes define what is actually supported.

## Intended capabilities

| Capability | Planned responsibility |
|---|---|
| Control plane | Organization identity, policy, orchestration, audit |
| Edge connectors | Authenticated collection from customer-controlled environments |
| Intelligence adapters | Integrate PacketWhisperer AI and other analysis engines |
| Temporal correlation | Reconstruct event sequences and incident timelines |
| Validation sandbox | Test proposed detection and remediation logic in isolation |
| Remediation workflow | Propose, approve, execute, and verify bounded changes |
| Intelligence exchange | Share minimized, policy-approved indicators across tenants |

These are architectural goals, not claims that every capability is implemented today.

## Initial delivery milestones

1. Foundation: architecture, threat model, API contracts, development standards.
2. Identity and tenancy: organization boundaries, service identities, authorization.
3. Telemetry ingestion: versioned event contract, validation, provenance, audit.
4. Investigation: PacketWhisperer adapter and evidence-linked findings.
5. Correlation: temporal event reconstruction and incident timelines.
6. Validation: isolated simulation and policy testing.
7. Remediation: approval-gated, bounded actions with rollback and verification.
8. Federation: opt-in, privacy-preserving cross-organization intelligence.

## Security posture

AEGIS CLOUD is not yet a production security product. Do not connect it to production networks, ingest real customer data, or enable automated changes until the relevant controls have been implemented, independently reviewed, and tested.

See:
- [Implementation status](docs/IMPLEMENTATION_STATUS.md)
- [Telemetry API contract](docs/API_CONTRACT.md)
- [Operator guide](docs/OPERATIONS.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Development plan](docs/DEVELOPMENT_PLAN.md)
- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md)

## Repository status

**Stage:** v0.1 secure foundation in progress.

The `foundation/secure-service-skeleton` branch contains a FastAPI service, SQLAlchemy tenant/event models, Alembic migrations, hashed agent-token authentication, authenticated event ingestion with Ed25519 request signatures and nonce replay protection, transactional audit records, configurable event timestamp freshness bounds, request-body bounds, per-agent and per-tenant Redis-backed ingestion quotas, and global peer-IP API rate limiting. Agent provisioning and agent token/signing-key rotation can export one-time credential bundles to exclusive POSIX files with owner-only permissions instead of writing secrets to terminal output. CI runs linting, PostgreSQL migrations, and the automated test suite against PostgreSQL 16 and Redis 7 on Python 3.11 and 3.12. These are foundational controls, not a complete production identity or security system. Trusted-proxy-aware end-client IP attribution, transport-level connection controls, tamper-evident external audit anchoring, mTLS, edge private-key protection, and PacketWhisperer integration remain outstanding. See [implementation status](docs/IMPLEMENTATION_STATUS.md) for the verified scope.

## License

License terms will be added after the open-source and commercial boundaries are decided. Until then, no license grant is implied by publication of this repository.
