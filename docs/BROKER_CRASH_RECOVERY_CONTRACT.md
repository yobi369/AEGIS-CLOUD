# Broker crash-recovery contract

**Status:** Design and fail-closed state guardrails only. No broker daemon, restart
scanner, host quarantine controller, or evidence-backed reconciliation service exists.

## Safety invariant

A crash, timeout, lost IPC response, expired lease, missing process, or unavailable
host is an unknown outcome. It is never evidence that a job succeeded, failed, or
was destroyed. Any job whose dispatch may have crossed the host-side-effect boundary
without a durable terminal result must be recorded as `indeterminate`.

The current broker state graph freezes `indeterminate`: generic transitions cannot
restart it, mark it successful, or claim termination. This is intentionally stricter
than the future design. No automated recovery path currently releases this state.

## Required future recovery sequence

1. **Close admission.** A restarted broker begins in recovery-only mode. No new
   high-assurance job is accepted until recovery is complete.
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
  writes, rollback coupling, and launch-attempt-bound event retries; CI verification
  is pending for the latest event-ledger changes.

Not implemented:
- Broker restart scanner or recovery worker; the lease store only coordinates future ownership.
- Host quarantine controller.
- Resource inventory and ownership attestation.
- Reconciliation evidence ledger or privileged host probes.
- Broker daemon, IPC server, Firecracker process management, or production execution.

No real host execution is permitted by this contract. A lease fencing token does not itself fence external host resources.
