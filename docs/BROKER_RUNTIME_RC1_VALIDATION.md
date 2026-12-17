# Broker runtime RC1 validation

**Status:** integration candidate; CI validation for this exact branch head is pending. This document records what the candidate contains and what the available tests can and cannot prove.

## Integrated scope

- Tenant-scoped broker request authorization, complete-request Ed25519 verification, PostgreSQL nonce/replay protection, approved-proposal checks, idempotent job reservation, and revision-fenced state transitions.
- Bounded Linux Unix-domain IPC with kernel peer-credential checks, a fixed worker pool, bounded backpressure, per-connection database sessions, graceful shutdown, and a PostgreSQL session-level singleton lock.
- Client-side reconciliation after uncertain IPC delivery using the exact tenant and idempotency key; the client does not blindly resubmit an action.
- Fail-closed startup gating, PostgreSQL recovery leases with fencing tokens, append-only hash-chained recovery evidence, signed host-inventory verification, and read-only recovery inspection.
- Read-only Linux resource inventory collection, systemd-credential-backed Ed25519 observer signing, an operator-facing recovery planner, and PostgreSQL-backed quarantine cases and single-use release authorization records.
- Host preflight and Firecracker provider contracts, including read-only probes and signed evidence models. These describe and evaluate prerequisites; they do not launch a VMM or enforce host controls.

## Disposable CI validation environment

The CI workflow runs on `ubuntu-latest` and starts an isolated PostgreSQL 16 service container for each Python matrix job (3.11 and 3.12). The full test suite includes Linux Unix-domain socket and peer-credential tests, broker service lifecycle and lost-acknowledgement tests, PostgreSQL transaction/concurrency tests, recovery evidence and quarantine-store tests, and migration-object verification. CI also builds the API image and smoke-tests it as a non-root user with a read-only root filesystem, dropped capabilities, and `no-new-privileges`.

This is real execution of the non-privileged Linux broker service and PostgreSQL persistence tests on a disposable CI runner. It is not a dedicated KVM host test. The container smoke test is for the API image, not a Firecracker guest.

## Explicitly not validated or enabled

- No privileged host executor, Firecracker or jailer process lifecycle, guest launch, or guest teardown.
- No actual KVM-backed guest isolation, cgroup resource enforcement, seccomp enforcement, network namespace/TAP/firewall enforcement, or deny-egress proof.
- No privileged host resource creation, cleanup, quarantine enforcement, or host unisolation.
- No automated recovery worker, restart scanner, process signaling, resource deletion, or state transition from `indeterminate`.
- No independently deployed observer service or real-host validation of the read-only inventory collector.
- No production KMS/HSM/TPM signing-key custody, managed key rotation, external WORM archive deployment, or independent security certification.

A persisted quarantine case or release authorization is a database record. It does not isolate or unisolate a host. A signed inventory authenticates supplied evidence under its trust configuration; it does not prove kernel enforcement.

## RC1 acceptance gates

1. Fresh Python 3.11 and 3.12 CI jobs pass on this exact integration commit, including PostgreSQL migration verification and the complete test suite.
2. A separate, disposable Linux/KVM environment is provisioned with documented kernel, cgroup v2, KVM, seccomp, network, storage, and systemd prerequisites.
3. Independent tests verify actual guest lifecycle, process identity, resource ownership, deny-egress policy, quota enforcement, crash/orphan handling, and complete teardown.
4. Recovery operations are exercised against real host observations, with explicit operator authorization and independent review of the quarantine/release path.
5. Production signing-key custody, external evidence retention, backups, monitoring, rollback, and incident procedures are reviewed before any production deployment.

## Validation record

| Gate | Result | Evidence |
|---|---|---|
| Python 3.11 CI | Pending for RC1 head | [Actions runs](https://github.com/yobi369/AEGIS-CLOUD/actions) |
| Python 3.12 CI | Pending for RC1 head | [Actions runs](https://github.com/yobi369/AEGIS-CLOUD/actions) |
| PostgreSQL 16 migration and schema verification | Pending for RC1 head | [Migration verifier](../scripts/verify_broker_recovery_evidence_migration.py) |
| Linux IPC and PostgreSQL integration tests | Pending for RC1 head | Full pytest suite on `ubuntu-latest` |
| Dedicated Linux/KVM host execution | Not performed | Requires separate disposable host |

**Release decision:** do not deploy this candidate to production or enable host-mutating execution. Passing CI validates the implemented software boundaries only; the dedicated host and independent-review gates remain open.
