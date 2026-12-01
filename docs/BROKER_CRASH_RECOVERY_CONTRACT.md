# Broker crash-recovery contract

**Status:** Fail-closed classification, PostgreSQL lease coordination, an admission-only IPC daemon, a read-only startup recovery gate, and a PostgreSQL singleton advisory lock exist. The gate refuses to start admission when durable jobs are in `starting`, `running`, `terminating`, or `indeterminate`, or when any job has a dispatch-intent event (including terminal jobs awaiting external reconciliation). The advisory lock prevents multiple admission daemons sharing the same PostgreSQL database; it is not a maintenance lock for independent executors. No restart scanner, independently deployed observer service, durable host quarantine controller, or evidence-backed reconciliation worker exists. A read-only Linux inventory collector library, signed inventory verifier, and systemd-credential-backed observer signer are available as primitives; real-host collection and enforcement remain unvalidated. The daemon never dispatches jobs or executes host operations.

## Safety invariant

A crash, timeout, lost IPC response, expired lease, missing process, or unavailable
host is an unknown outcome. It is never evidence that a job succeeded, failed, or
was destroyed. Any job whose dispatch may have crossed the host-side-effect boundary
without a durable terminal result must be recorded as `indeterminate`.

The current broker state graph freezes `indeterminate`: generic transitions cannot
restart it, mark it successful, or claim termination. This is intentionally stricter
than the future design. No automated recovery path currently releases this state. The `aegis-broker-recovery-check` CLI exposes blocked job IDs and reasons for operator review; it is read-only. A signed, freshness-bounded host inventory verifier now exists as a primitive, A read-only collector library and a systemd-credential signer adapter now exist, but no independently deployed observer service or automated reconciliation worker is deployed.

## Implemented evidence ledger boundary

The PostgreSQL recovery evidence ledger stores tenant/job-scoped descriptive evidence with a per-job sequence, idempotency key, launch-attempt binding, and SHA-256 hash chain. PostgreSQL rejects ordinary UPDATE/DELETE operations through a trigger. Verification recomputes the complete chain and identifies gaps or altered records. The chain is tamper-evident, not proof of source authenticity and not immutable against a privileged database owner; independent signatures and externally anchored checkpoints remain future work. See [Broker recovery evidence ledger](BROKER_RECOVERY_EVIDENCE_LEDGER.md).

## Implemented classification boundary

`aegis_cloud.broker_recovery_classification` is a pure classifier over supplied durable state and externally verified evidence. It performs no host probe, state transition, lease acquisition, dispatch, or reconciliation.

- `queued` with no dispatch intent and no launch-attempt identity is classified as certainly undispatched.
- `queued` with a dispatch intent and `starting` are classified as indeterminate.
- `running` without an available host observation is indeterminate; an observed active resource is reported as active, never terminal.
- Terminal states require independently observed, integrity-verified evidence bound to the exact tenant, job, launch-attempt, expected host identity from durable dispatch intent, and terminal state. A terminal claim without dispatch intent, expected host identity, or an exact host-reference match remains review-required. Evidence timestamps must be timezone-aware, no more than 60 seconds old at evaluation, and not in the future; stale or clock-inconsistent observations remain review-required.
- `terminated` additionally requires positive resource-absence confirmation.
- Missing, mismatched, or untrusted evidence requires review; it never authorizes a state change.

The PostgreSQL recovery lease store coordinates exclusive ownership for already-indeterminate jobs. It uses bounded expiry and monotonically increasing fencing tokens. It does not make external resources obey those tokens.

## Required future recovery sequence

1. **Close admission.** The current startup gate performs a read-only scan and
   refuses to start the admission daemon while uncertain jobs exist. This is a
   fail-closed stop, not a recovery-only worker or a cluster-wide maintenance
   lock. A future executor must add an atomic distributed admission gate before
   any host-side effect is enabled.
2. **Load durable intent.** Read the last committed job revision, dispatch intent,
   host identity, and launch-attempt identity. If durable state is unavailable or
   inconsistent, keep admission closed.
3. **Classify uncertainty.** Any dispatch/allocation intent without a durable
   terminal result becomes `indeterminate`. Do not infer outcome from elapsed time.
4. **Inventory owned resources.** Inspect only broker-owned resource namespaces.
   Correlate VMM processes using job ID, launch-attempt ID, host identity, and
   process start identity; inspect the corresponding cgroup, network namespace,
   TAP device, job directory, and writable overlays.
5. **Preserve unknown resources.** Never kill, adopt, or delete a resource whose
   ownership cannot be positively established. Quarantine the host if any resource
   is orphaned or ambiguous.
6. **Persist evidence first.** Store observer identity, timestamp, host/job/attempt
   identity, resource observations, cleanup checks, and an integrity-protected
   evidence digest before any authoritative state change.
7. **Require explicit reconciliation.** A future dedicated, separately authorized
   reconciliation API may move an indeterminate job only when independent evidence
   supports the outcome. It must append an immutable reconciliation record and
   audit event. The generic transition API must remain unable to do this.
8. **Resume carefully.** Keep the host quarantined until every owned resource is
   accounted for and a recovery report is committed. A retry is a new dispatch with
   fresh authorization, not an automatic replay of an uncertain side effect.

## Required failure-injection tests

Before implementing privileged runtime behavior, test process/power loss between
each durable write and host side effect; duplicate recovery workers; stale leases;
PID reuse; partial allocation; partial teardown; orphaned cgroups and TAP devices;
host reboot; database restore; corrupted or unavailable evidence storage; and
reconciliation interrupted at every step.

The test oracle must prove that uncertain jobs remain indeterminate, no duplicate
VMM is launched, unowned resources are not deleted, the host stays quarantined on
ambiguity, and terminal success/destruction is recorded only after positive evidence.

## Current implementation boundary

Implemented:
- Durable tenant-scoped SQL job identity and idempotency.
- Revision-checked state transitions.
- Append-only, tenant/job-scoped dispatch-intent event ledger with unique event keys and monotonic per-job sequence numbers.
- A transactionally coupled `queued -> starting` transition and dispatch-intent append; caller must commit before any external side effect.
- Idempotent event retry bound to the same launch-attempt ID; conflicting attempt reuse is rejected.
- A fail-closed state graph that freezes indeterminate jobs.
- PostgreSQL 16 integration tests for concurrent reservations, competing CAS writers,
  rollback, savepoint recovery, frozen `indeterminate` state, atomic dispatch-intent
  writes, rollback coupling, and launch-attempt-bound event retries; verified passing in Python 3.11 and 3.12 CI.
- PostgreSQL 16 recovery-lease tests for competing claims, expiry takeover, fencing,
  renewal/release, and stale-owner rejection; verified passing in Python 3.11 and 3.12 CI.
- Pure recovery evidence classifier and unit tests for undispatched, indeterminate,
  active-resource, and identity-bound terminal evidence outcomes; verified passing in
  Python 3.11 and 3.12 CI.
- PostgreSQL append-only evidence ledger with hash-chain verification and mutation
  trigger; latest CI verification pending.

Not implemented:
- Broker restart scanner or recovery worker.
- Host quarantine controller.
- Resource inventory and ownership attestation.
- Reconciliation evidence ledger or privileged host probes.
- Restart recovery worker, host quarantine controller, resource inventory, Firecracker process management, or production execution. The separate admission-only IPC daemon is not a recovery worker.

No real host execution is permitted by this contract.
