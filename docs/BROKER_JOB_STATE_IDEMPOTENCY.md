# Broker job-state and idempotency contract

This milestone defines a non-privileged lifecycle and persistence boundary. It does
not create a broker daemon, database table, durable store, socket, or host runtime.

## Idempotency

A reservation is scoped by the pair `(tenant_id, idempotency_key)`. The canonical
request fingerprint covers the authorization claims (excluding the signature),
typed sandbox job specification, and idempotency key.

- A first request creates one job identity in `accepted`.
- An identical retry returns the same job ID, fingerprint, state, and revision.
- Reuse of the same tenant-scoped key for a different fingerprint is rejected.
- Different tenants may independently use the same UUID idempotency key.
- Production storage must enforce a unique constraint on tenant + idempotency key
  and perform insert-or-read plus fingerprint comparison transactionally.

## State lifecycle

Allowed transitions are explicit in `aegis_cloud.broker_job_state`. Terminal states
(`succeeded`, `failed`, `timed_out`, `terminated`) are immutable. An
`indeterminate` state represents uncertainty after a crash or lost response; it
cannot return to accepted/queued/starting. It may only move forward when independent
runtime evidence reconciles it to running, terminating, or a terminal outcome.

Each successful transition increments a revision. Production stores must implement
atomic compare-and-set on tenant, job ID, and expected revision. Stale writers must
not overwrite newer state.

## Concurrency and recovery

The in-memory fixture uses a process-local lock to exercise concurrency semantics.
This is not cross-process coordination and does not survive restart. A production
adapter must provide transactional uniqueness, row-level locking or equivalent
serializable compare-and-set behavior, durable state, and crash-recovery reconciliation.
It must never infer success or destruction from a timeout or missing response.

## Explicit limitations

- No persistent database adapter or migration exists in this milestone.
- No broker daemon, IPC, cryptographic key custody, signature implementation, or
  durable replay store is implemented.
- No privileged helper, Firecracker process, VM, namespace, cgroup, or network policy
  is created or modified.
- The in-memory store is a test fixture, not a security boundary or production store.
