# Durable Broker Quarantine and Release Authorization

## Scope

The quarantine persistence layer records an evidence-bound decision that a host
should remain under quarantine review. It is a database control-plane primitive,
not a host isolation mechanism. It does not configure firewalls, stop guests,
disable network interfaces, kill processes, delete files, or invoke a hypervisor.

## Quarantine recommendation

A recommendation is accepted only when all of the following hold:

- the broker job exists in the same tenant and is indeterminate;
- the supplied evidence record belongs to that exact tenant and job;
- the complete per-job append-only evidence hash chain verifies;
- the supplied evidence is the latest record for that job;
- the record is a resource-inventory observation for the exact launch attempt;
- the inventory host reference matches the requested host reference; and
- the inventory explicitly reports incomplete coverage, ambiguous ownership,
  or resources that do not all match the job.

A unique idempotency key makes retries return the same case. A second case for
the same tenant/job/launch attempt is rejected, even if a caller supplies a
different idempotency key.

## Release authorization

An approval is a separate, single-use receipt bound to the quarantine case and
its exact evidence hash. It includes an approver identity, an external
authorization-evidence reference, a hash of the verified proof, and a short
expiry (at most 15 minutes).

Authentication, role checks, and cryptographic proof verification are
intentionally outside this persistence class. The caller must complete those
checks before recording an approval. The store does not accept a raw approval
token or private key and does not claim that a string or hash alone proves an
operator's authority.

## Release record requirements

The database release transition requires:

1. an active case;
2. a row lock on the related job, serializing release against evidence append;
3. a current PostgreSQL recovery lease with the exact owner and fencing token;
4. a re-verified evidence hash chain;
5. the case's evidence record still being the latest job evidence;
6. an unexpired, unconsumed authorization bound to the exact evidence hash.

The approval is consumed and the case marked released in the caller's
transaction. The caller must commit the transaction. Replays and stale workers
are rejected.

## What release does not mean

A released database case is not proof that the host has been unisolated or that
resources are safe. No host mutation is performed. A future host quarantine
controller must separately verify enforcement state, execute a narrowly
authorized action, and collect independent post-action evidence before making
any claim about actual host isolation or release.

## Validation

PostgreSQL integration tests cover idempotent case creation, host identity
binding, stale fencing tokens, one-time approvals, and blocking release when
newer evidence has arrived. SQLite test runs skip these PostgreSQL-specific
transaction tests. CI must execute the PostgreSQL service jobs before this
implementation can be considered validated.
