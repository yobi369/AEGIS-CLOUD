# Broker recovery evidence ledger

**Status:** PostgreSQL append-only evidence persistence and hash-chain verification are
implemented. This ledger stores descriptive evidence only. It does not establish
that a host observation is truthful, attest a host, authorize a state transition,
or permit dispatch.

## Record contract

Migration `0011_broker_recovery_evidence` creates tenant/job-scoped records with:

- Per-job monotonically increasing sequence number.
- Caller-supplied idempotency key.
- Allowlisted evidence type: host observation, resource inventory, terminal
  confirmation, artifact integrity, or operator attestation.
- Optional launch-attempt binding.
- Opaque source reference and timezone-aware observation timestamp.
- Bounded JSON evidence data (16 KiB maximum).
- Previous-record SHA-256 and current-record SHA-256.

The canonical hash covers record identity, tenant, job, sequence, evidence key,
type, launch attempt, source reference, observation timestamp, evidence data,
and previous hash. The first record links to a fixed all-zero genesis hash.
Subsequent records link to the preceding record hash.

## Integrity and append semantics

- Appends lock the tenant-scoped broker job row, serialize per-job sequence
  allocation, and require the caller to commit the transaction.
- Retrying an identical evidence key returns the original record. Reusing that
  key with changed evidence is rejected.
- Evidence payloads reject unknown fields at the input model, excessive nesting
  and size, non-JSON values, non-finite numbers, and sensitive/executable field
  names such as credentials, tokens, shell commands, or authorization material.
- PostgreSQL trigger rejects UPDATE and DELETE on evidence rows.
- Verification recomputes every record hash, checks contiguous sequence numbers,
  and validates every previous-hash link. It reports the first broken sequence.
- Reads and writes require the exact tenant and job identity. Cross-tenant
  lookups fail as not found.

The SHA-256 chain is tamper-evident, not cryptographic proof of origin or
immutability against a privileged database owner/superuser. A sufficiently
privileged actor who can disable triggers and rewrite the complete chain can
recompute unkeyed hashes. Evidence authenticity requires separately trusted
signatures/attestation and independent key custody. Stronger tamper resistance
requires externally anchored signed checkpoints or independently administered
WORM storage; neither is implemented here.

## Explicit non-goals

No host probe, host attestation, evidence collector, signature verifier, signing
key custody, external checkpoint service, WORM archive, quarantine controller,
recovery worker, or reconciliation engine is implemented. A record's presence
or a valid hash chain must never be interpreted as proof that its contents are
true. Evidence remains untrusted input until independently authenticated and
evaluated by policy.

No host operation or automatic retry is enabled by this ledger.
