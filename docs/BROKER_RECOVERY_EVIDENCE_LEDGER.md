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

## Signed external checkpoints

The companion `aegis_cloud.broker_recovery_checkpoint` module can create a
portable Ed25519-signed checkpoint only from a successful full-chain verification
whose record count matches the claimed sequence. The signature binds the tenant,
job, sequence, terminal hash, checkpoint time, format version, and signing key ID.
Verification uses an independently supplied trusted public-key map and rejects
unknown key IDs, modified claims, and invalid signatures. The JSON envelope can
be exported for retention outside the evidence database.

The signer accepts caller-owned Ed25519 key objects through an injected interface;
the module does not load, generate, rotate, persist, or escrow private keys. A
production deployment must use independently administered key custody, a
documented key-rotation/revocation process, and an external append-only or WORM
checkpoint destination. The current implementation supplies signing and
verification primitives only: it does not upload, schedule, timestamp through
a trusted authority, or independently retain checkpoints. A valid signature
proves that the holder of the corresponding private key signed these claims; it
does not prove that the underlying host evidence is truthful.

## External immutable checkpoint archive contract

The checkpoint module now defines an `ImmutableCheckpointArchive` protocol and
`archive_signed_checkpoint` helper. The adapter must write the deterministic
tenant/job/sequence/hash object key with write-once semantics and return an
object-lock receipt containing the version ID, retention deadline, lock status,
and SHA-256 digest. The helper requires at least one year of retention, a
confirmed lock, the exact object key, a version ID, and a digest matching the
signed checkpoint bytes.

This is an adapter contract and validation layer, not a deployed WORM backend.
No S3 Object Lock, Azure immutable blob, GCS retention-lock, or other provider
adapter is configured. The receipt is only as trustworthy as the external
provider adapter and its credentials; independent verification and retention
monitoring remain required.

### Checkpoint identity binding

A chain-verification result carries the exact tenant and job identifiers that
were queried. Checkpoint creation derives those identifiers from the verification
result rather than accepting caller-supplied identity labels. This prevents a
valid terminal hash from being signed under a different tenant/job context.
The checkpoint still represents a signed statement by the key holder; it is
not proof that the evidence source or host itself is trustworthy.
