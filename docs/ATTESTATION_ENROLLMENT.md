# Atomic attestation enrollment

## Scope

The enrollment service stages three security-sensitive state changes in one
caller-owned SQL transaction:

1. Verify the explicitly enabled software-test attestation profile and consume
   its single-use, agent-bound challenge.
2. Register or rotate the agent's Ed25519 public signing key.
3. Write an agent-attributed audit record containing the evidence digest and
   challenge reference, but no raw evidence or private key.

The service uses a row lock on the agent record and never commits on its own.
The API or trusted verifier integration must commit once after the service
returns. On any exception or commit failure, the caller must roll back the
session so challenge consumption, key registration, and audit all roll back.

## Enrollment state rules

- `device_enrollment` is accepted only when the agent has no registered key.
- `signing_key_rotation` is accepted only when the agent already has a key.
- The authenticated bearer identity and organization scope are checked against
  the persisted agent row.
- Only the public key in verified evidence is stored. No private key is
  generated, received, or persisted by this service.

## Security boundary

This milestone wires only the existing `aegis-test-ed25519-v1` software test
profile. It is disabled by default and must be explicitly enabled by a trusted
caller with an injected trust-root set. A software-signed claim is not proof of
TPM, HSM, secure-element, firmware, PCR, or device identity. The service is not
a production hardware-attestation endpoint and is not exposed as a public API.

A production verifier must replace the test profile with hardware evidence
validation, trust-chain and revocation policy, device identity checks, and
hardware-in-the-loop testing before any production enrollment route is enabled.


## Concurrency and transaction guarantees

The enrollment service acquires the authenticated agent row lock before
verifying and consuming the challenge. This serializes enrollment and rotation
state checks for the same agent on databases that support row-level locking.
The challenge consumption, signing-key mutation, and audit insert remain in
the caller's single transaction. The caller must roll back after every
exception and after any commit failure.

Tests cover wrong-organization and revoked-agent rejection before challenge
consumption, plus rollback proving that challenge consumption, key mutation,
and the audit record are reverted together. SQLite-based tests exercise
functional behavior; PostgreSQL CI migration verification does not replace
a dedicated multi-connection concurrency test against PostgreSQL.
