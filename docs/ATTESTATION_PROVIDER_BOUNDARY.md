# Attestation provider boundary

## Purpose

The provider boundary defines how AEGIS will dispatch versioned attestation
profiles to trusted verifier adapters. It is an interface and policy gate, not
a TPM, HSM, certificate, quote, PCR, firmware, or secure-element implementation.

## Dispatch rules

- Evidence must name an exact, versioned profile and evidence type.
- The profile must be explicitly enabled by trusted server configuration.
- A provider must be registered under that exact profile identifier and declare
  the same profile and evidence type.
- Unknown, disabled, unavailable, mismatched, or failing providers are rejected.
  There is no fallback to a software profile or a different provider.
- The provider must independently verify the profile's cryptographic evidence,
  trust chain, revocation state, freshness, challenge, device identity, signing
  key binding, and configured policy before returning verified claims.
- The dispatcher binds returned agent, challenge, and purpose claims to values
  supplied by the authenticated server, and checks the provider's declared
  assurance level.

## Assurance boundary

The `hardware_verified` assurance level is a trusted provider declaration, not
a field accepted from client evidence. A provider must return a verified device
identity for this level. The dispatcher cannot make an incomplete or malicious
provider trustworthy; production adapters require independent review, negative
tests, test vectors, and hardware-in-the-loop validation.

The existing `aegis-test-ed25519-v1` software profile remains separate, disabled
by default, and is not automatically registered or enabled by this boundary.
No TPM/HSM evidence format is currently implemented by this change. No public
attestation enrollment route is added.

## Integration requirements

Before integrating a hardware provider:

1. Select and document a concrete hardware family and evidence format.
2. Implement strict parsing and cryptographic verification against authoritative
   format specifications and maintained libraries.
3. Validate trust roots, certificate/endorsement-key policy, revocation, device
   identity, quote freshness, nonce/challenge binding, and measurement policy.
4. Prove the attested signing key is the same key registered for agent signing.
5. Add malformed, replay, downgrade, unknown-root, revoked-root, stale-evidence,
   wrong-device, wrong-agent, and policy-mismatch test vectors.
6. Run hardware-in-the-loop tests on supported devices before enabling a profile.

This interface alone is not production hardware attestation and does not change
AEGIS production-readiness status.
