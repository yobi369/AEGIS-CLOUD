# Attestation evidence verification boundary

## Current milestone

AEGIS includes an internal evidence-verification primitive in
`aegis_cloud.attestation_evidence`. It verifies a deliberately named
`aegis-test-ed25519-v1` software profile against an explicitly injected trust
store, checks authenticated-agent and challenge bindings, enforces a short
evidence freshness window, and consumes the challenge only after cryptographic
and policy checks succeed.

This is a test harness and verifier boundary, not a production attestation
service. The profile proves only that a test signing key signed the supplied
claims. It does not prove that a key is held in a TPM, HSM, secure element, or
other hardware-backed boundary.

## Fail-closed rules

- Software evidence is disabled unless the caller explicitly opts into the
  test profile.
- The verifier accepts only the exact documented field set and one profile.
- Trust roots are injected by trusted application configuration; evidence
  cannot add or replace roots. Unknown or revoked roots are rejected.
- Evidence signatures use canonical JSON, a domain-separated message, strict
  unpadded Base64URL decoding, and Ed25519.
- Agent identity must equal the identity established by bearer authentication.
  Tenant identity is never accepted from evidence.
- Purpose, challenge ID, challenge secret, issue time, nonce, algorithm, and
  public key are covered by the root signature.
- The verifier checks the signature and policy before invoking the existing
  atomic, agent-bound, purpose-bound, expiring, single-use challenge consume
  operation. A replay or failed challenge transition is rejected.
- The module does not persist raw evidence, device claims, or private key
  material. It returns a digest and minimal verified metadata to its caller.

The module is intentionally not exposed as a public HTTP endpoint in this
milestone. Challenge issuance is a separate authenticated endpoint and now has
a dedicated per-agent quota (5 requests per minute and 30 per day by default).
Production uses the shared Redis limiter and fails closed if it is unavailable;
local development uses a process-local limiter. A future evidence endpoint must
add bounded request size, per-agent verification quotas, append-only audit
handling for accepted and rejected attempts, transactional key registration,
and explicit runtime trust-store configuration before exposure.

## Hardware attestation remains unimplemented

No TPM 2.0 quote parser, endorsement-key certificate validation, manufacturer
trust chain, HSM attestation format, secure-boot/PCR policy, firmware measurement
verification, device revocation feed, mTLS binding, or hardware-in-the-loop
validation is implemented here. The verifier rejects unknown profiles rather
than treating a profile name such as `tpm2` as evidence.

A production hardware provider must define its actual evidence format and
algorithm support, verify certificate chains and revocation against
operator-controlled roots, bind the attested key to the authenticated agent
and enrollment transaction, enforce platform-specific measurement policy,
and pass hardware-in-the-loop tests. It must not silently fall back to the
software test profile.
