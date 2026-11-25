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
The SQLite fixture validates the data-access contract only; production concurrency
claims depend on PostgreSQL's unique constraints and atomic UPDATE semantics.

No broker daemon, Firecracker process, VM, namespace, cgroup, network rule,
credential, or production response action is created or changed by this module.
