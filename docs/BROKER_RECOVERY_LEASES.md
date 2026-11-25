# Broker recovery lease contract

**Status:** PostgreSQL persistence and contention tests only. No recovery worker,
dispatcher, host inventory, quarantine controller, or host-side action exists.

## Ownership model

Migration `0010_broker_recovery_leases` adds one tenant/job-scoped lease row.
Only jobs already in `indeterminate` may be leased. The lease contains an owner
UUID, database-clock acquisition/expiry timestamps, and a monotonically increasing
fencing token.

- First acquisition creates fencing token 1.
- An unexpired lease cannot be acquired by another owner.
- Expired lease takeover increments the fencing token atomically.
- Renewal requires the exact tenant, job, owner, fencing token, and an unexpired lease.
- Release requires the exact tenant, job, owner, and fencing token.
- A stale owner cannot renew or release a successor's lease.
- Lease durations are bounded to 1–300 seconds.
- PostgreSQL is required; other dialects fail closed.
- The caller owns the transaction and must commit before treating a lease as acquired.

The database clock controls expiry comparisons and writes. A worker must carry the
fencing token into every future recovery write; checking only the owner UUID is not
sufficient. Any future external resource controller must also reject stale fencing
tokens. The lease alone cannot fence a host process or a privileged side effect.

## Concurrency and failure semantics

The acquisition path locks the tenant-scoped job row and uses a PostgreSQL
`INSERT .. ON CONFLICT .. DO UPDATE .. WHERE expires_at <= now() RETURNING`
operation. Competing claims serialize on the job row. A live lease returns no
ownership receipt; a successful takeover advances the fence. A transaction rollback
must not publish ownership to the caller.

PostgreSQL 16 tests cover competing claims, active-lease exclusion, renewal,
release, expired takeover, monotonic fencing, stale-owner rejection, and recovery
eligibility. Passing CI validates database coordination only; it does not validate
distributed worker scheduling or external resource fencing.

## Explicit non-goals

This milestone does not implement a recovery worker, lease heartbeat loop, leader
election, job reconciliation, host quarantine, host probing, resource inventory,
VMM process management, or dispatch. It does not transition an indeterminate job
to a terminal state. No lease holder is authorized to execute a host operation.

No real host execution is permitted until independent security controls and
host-level enforcement have been verified.
