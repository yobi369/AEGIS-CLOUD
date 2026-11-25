# Durable broker job persistence

The broker now has a SQLAlchemy-backed job store contract in
`aegis_cloud.sql_broker_job_store.SqlBrokerJobStore`, backed by the
`broker_jobs` table (migration `0008_broker_jobs`).

## Guarantees implemented

- Database uniqueness on `(tenant_id, idempotency_key)` makes the reservation key
  durable and tenant-scoped.
- An identical retry returns the original job ID and fingerprint; reuse of the
  same key for a different canonical request raises an idempotency conflict.
- Reservation uses a savepoint so a uniqueness race does not invalidate the
  caller's surrounding transaction.
- State transitions use a revision-checked SQL UPDATE and increment the revision
  atomically. A stale writer receives a conflict instead of overwriting newer state.
- Reads and updates always include the tenant ID in their predicates.
- State and revision constraints are also enforced by the database.

## Operational contract

The caller owns the SQLAlchemy session and transaction boundary. It must commit
successful reservations/transitions and roll back failed surrounding work.
The store does not launch jobs, contact hosts, verify authorization signatures,
consume authorization nonces, or perform privileged operations.

The migration is database-backed persistence, but it does not by itself prove
multi-host runtime safety or broker availability. PostgreSQL concurrency and
failure behavior must be exercised in CI and deployment integration tests.
The PostgreSQL 16 CI service runs dedicated integration tests for concurrent
idempotent reservations (one stable job identity), competing compare-and-set writers
(one winner), rollback of uncommitted reservations, savepoint recovery after an
idempotency conflict, and the frozen `indeterminate` state. These tests passed in the
Python 3.11 and 3.12 CI jobs on the current PR head. SQLite tests remain useful for
the portable data-access contract but do not establish PostgreSQL concurrency behavior.

No broker daemon, Firecracker process, VM, namespace, cgroup, network rule,
credential, or production response action is created or changed by this module.


## Dispatch-intent ledger (recovery foundation)

Migration `0009_broker_job_events` adds a tenant/job-scoped event ledger. The
initial allowlisted event is `dispatch_intent_recorded`. Each row has a monotonic
per-job sequence, unique event key, job revision, and launch-attempt ID; it contains
no command, credential, host path, or arbitrary payload.

`SqlBrokerJobStore.record_dispatch_intent` uses a row lock and a nested transaction
to append the event and move a queued job to `starting` atomically. A repeated event
key is accepted only for the same launch-attempt ID. If the event append or state
transition fails, the nested transaction rolls both back. The caller owns the outer
transaction and must commit it before any future external side effect.

This is a durable intent record, not proof that a host received or executed anything.
No dispatcher consumes this ledger, and no host action is performed. PostgreSQL
failure-injection and contention tests are required before considering this
transaction boundary verified.
