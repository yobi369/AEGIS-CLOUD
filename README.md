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

## Security posture

AEGIS CLOUD is not yet a production security product. Do not connect it to production networks, ingest real customer data, or enable automated changes until the relevant controls have been implemented, independently reviewed, and tested.

See:
- [Implementation status](docs/IMPLEMENTATION_STATUS.md)
- [Telemetry API contract](docs/API_CONTRACT.md)
- [Operator guide](docs/OPERATIONS.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Production deployment boundary](docs/PRODUCTION_DEPLOYMENT.md)
- [Broker recovery planning policy](docs/BROKER_RECOVERY_PLANNING_POLICY.md)
- [Broker quarantine and release authorization](docs/BROKER_QUARANTINE_AUTHORIZATION.md)
- [Broker runtime RC1 validation](docs/BROKER_RUNTIME_RC1_VALIDATION.md)
- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md)

## Repository status

**Stage:** broker runtime RC1 engineering candidate; not production-ready.

The candidate integrates tenant-scoped broker authorization, PostgreSQL replay protection and idempotent admission, bounded authenticated Linux Unix-domain IPC, an admission-only service with a PostgreSQL singleton lock, startup recovery gating, recovery leases and evidence ledgers, signed inventory verification, a read-only Linux inventory collector, systemd-credential-backed observer signing, recovery planning, and durable quarantine/release authorization records. CI runs on Linux with PostgreSQL 16 and Python 3.11/3.12, including the broker IPC and PostgreSQL integration tests, and builds and smoke-tests a restricted non-root API container.

These are admission, evidence, planning, and persistence primitives—not a production executor. No privileged host mutation, Firecracker VMM lifecycle, KVM/cgroup/network enforcement, quarantine enforcement controller, or automated recovery worker is enabled. The observer collector is not a deployed host service; systemd credentials are not KMS/HSM custody; and a database release authorization does not unisolate a host. Real host execution remains disabled. See [RC1 validation](docs/BROKER_RUNTIME_RC1_VALIDATION.md), [implementation status](docs/IMPLEMENTATION_STATUS.md), and the [production deployment boundary](docs/PRODUCTION_DEPLOYMENT.md).

## License

License terms will be added after the open-source and commercial boundaries are decided. Until then, no license grant is implied by publication of this repository.
