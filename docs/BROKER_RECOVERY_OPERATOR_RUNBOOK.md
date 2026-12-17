# Broker recovery and quarantine operator runbook

**Status:** Design and operator procedure only. The repository has durable job state, an admission-only IPC service, a read-only startup gate, recovery leases, an evidence ledger, a pure classifier, and a signed inventory verifier. It does not yet have a production host observer, recovery worker, quarantine controller, cleanup executor, or reconciliation API.

## Non-negotiable safety rules

1. An uncertain dispatch is not a failed job and is not proof that resources are absent.
2. Never kill, adopt, detach, or delete a resource unless ownership is positively bound to the exact tenant, job, launch attempt, host, and process-start identity.
3. An incomplete or unavailable inventory is not an empty inventory.
4. Never clear quarantine solely because a lease expired, a process is missing, a guest reported completion, or a cleanup command returned success.
5. A recovery lease coordinates workers; its fencing token does not by itself fence an external host process.
6. Preserve evidence before any future state transition or destructive action.
7. Until the privileged executor and recovery path are independently validated, keep real host execution disabled.

## Current safe operator procedure

### 1. Stop admission and preserve state

- Do not restart or bypass the startup recovery gate to make admission available.
- Confirm the admission-only broker remains stopped when uncertain dispatches are present.
- Preserve database backups, broker logs, service logs, deployment identity, and relevant audit records.
- Do not edit job state rows manually or delete recovery evidence.

### 2. Inspect durable records

For each blocked job, correlate:
- tenant ID, job ID, job revision, current state;
- dispatch-intent event and its idempotency key;
- launch-attempt ID and expected host reference;
- last evidence sequence and hash-chain verification result;
- current recovery lease owner, expiry, and fencing token;
- authorization key ID and approval/request binding.

A missing record, broken hash chain, conflicting identity, or unavailable database means the case remains blocked and requires escalation.

### 3. Obtain independent host evidence

A future separately deployed observer must collect all required namespaces: VMM processes, cgroups, network namespaces, TAP devices, job directories, and writable overlays. Its identity and signing key must be provisioned independently of the broker being investigated.

The inventory must be challenge-bound, fresh, complete, and bound to the exact tenant/job/attempt/host/observer identity. Each resource must include enough stable identity to prevent PID reuse or path reuse from being mistaken for the original resource. Incomplete probes, unknown ownership, duplicate identities, stale evidence, observer outage, or signature failure must keep the host quarantined.

### 4. Classify without mutating

Use the pure recovery classifier only after evidence verification. Record whether the result is certainly undispatched, active, terminal with verified resource absence, or review-required. A classification result is not itself permission to execute cleanup or change job state.

### 5. Quarantine policy

A future quarantine controller must:
- use a durable host-scoped quarantine record and a monotonic generation/fencing token;
- block all new high-assurance allocations on that host;
- fail closed if the quarantine store is unavailable;
- require evidence-backed, separately authorized clearance;
- prevent a stale recovery worker from clearing a newer quarantine generation;
- retain the reason, evidence digest, actor, timestamps, and approval references.

Unknown or ambiguous resources keep the entire host quarantined. Do not scope quarantine down to a job unless isolation boundaries and ownership have been independently demonstrated.

### 6. Cleanup and reconciliation gate

No cleanup is permitted through this runbook. Before a future cleanup executor is enabled, it must have:
- exact allowlisted resource operations (no shell or arbitrary path interface);
- tenant/job/attempt/host and process-start identity checks immediately before each operation;
- host-side fencing enforcement, not only a database lease;
- idempotent operations with bounded timeouts;
- pre-action and post-action signed evidence;
- durable evidence-ledger append before authoritative state mutation;
- explicit operator authorization and separation of duties;
- crash-injection tests at every operation boundary.

A job may become terminal only through a dedicated reconciliation transition whose preconditions require complete, independently verified evidence. Generic state transitions must not be extended to bypass this rule.

### 7. Resume admission

Admission can resume only after every uncertain dispatch is reconciled, all host resources are accounted for, quarantine is cleared by the dedicated authorized workflow, the evidence ledger verifies, and a fresh startup gate succeeds. If any dependency is unavailable or ambiguous, keep admission closed.

## Recovery acceptance checklist (software-only before practical host validation)

- [ ] Tests cover incomplete inventory, stale evidence, replayed challenge, wrong observer, wrong host, wrong attempt, duplicate resource identity, and unknown ownership.
- [ ] Tests cover lease expiry and stale fencing tokens across concurrent workers.
- [ ] Tests cover quarantine generation races and fail-closed storage outage.
- [ ] Tests cover evidence-ledger append failure and hash-chain corruption.
- [ ] Tests cover crash points before and after every durable write and every future host operation.
- [ ] Tests prove generic APIs cannot clear quarantine or terminalize an indeterminate job.
- [ ] Operator authorization, separation of duties, and audit references are enforced.
- [ ] Recovery worker cannot dispatch new work or broaden its resource-operation allowlist.
- [ ] Real Linux/KVM enforcement and teardown are separately tested before production enablement.

## Explicitly deferred practical validation

The following require a dedicated Linux/KVM host and are not proven by mocks or CI fixtures: KVM access, cgroup enforcement, seccomp profile enforcement, deny-egress network behavior, Firecracker/jailer lifecycle, process identity under PID reuse, residual-resource cleanup, crash recovery, and host quarantine enforcement.
