# TPM 2.0 attestation profile decision

**Status:** Design selected; implementation not enabled  
**Profile identifier:** `aegis-tpm2-quote-certify-v1`  
**Evidence type:** `tpm2-quote-certify-v1`

## Decision

The first hardware-attestation target is a narrowly scoped TPM 2.0 profile using a TPM-generated quote and a TPM `Certify` attestation for the agent signing key. The verifier will use the TPM 2.0 structures defined by the Trusted Computing Group (TCG) and a maintained TPM software stack; it will not parse TPM binary structures with handwritten offsets.

A quote alone is insufficient for agent-key enrollment. A quote proves a selected PCR state was signed by an attestation key (AK); it does not prove that the agent's separate request-signing key is TPM-resident. The profile therefore requires both:

1. **Quote:** a `TPMS_ATTEST` with the quote attestation type, exact server-derived qualifying data, configured PCR selection, and PCR digest; signed by the trusted AK.
2. **Certify:** a `TPMS_ATTEST` with the certify attestation type, exact same qualifying data, and the TPM Name of the submitted agent signing public area; signed by the same trusted AK.

The verifier must parse the public area, independently calculate its TPM Name, validate the key attributes and supported signing scheme, and prove the certified public key is byte-for-byte the key registered for the agent. The quote and certify signatures must both verify under the same trusted AK.

## Trust model

- Trust is established from server-side configuration, never from a certificate or public key supplied only by the claimant.
- Initial rollout uses explicit per-device AK public-key pins (SHA-256 fingerprints) provisioned through a trusted administrative process. A future profile may add a documented EK/AK certificate-chain and revocation policy; this profile must not imply that a self-signed AK is manufacturer-certified.
- A device is not trusted merely because its AK signature is valid. The AK must match the configured device record and must not be revoked.
- The evidence's device identifier is only a lookup hint. The verified device identity comes from the matched server-side AK pin.
- No client-supplied assurance, device identity, PCR policy, key attributes, or trust-root data may override server policy.

## Freshness and binding

The server supplies a one-time challenge. The verifier derives qualifying data using a domain-separated, canonical encoding of:

- profile identifier and profile version;
- authenticated organization and agent identifiers;
- challenge identifier and challenge secret;
- enrollment purpose; and
- SHA-256 digest of the exact agent signing public area.

Both TPM attestations must contain the exact expected qualifying data. The server's existing challenge lifecycle remains authoritative for expiry and single-use consumption. The challenge is consumed only after every cryptographic and policy check succeeds and the enrollment transaction commits.

## PCR and measurement policy

PCR selection and acceptable measurements are server-side policy, versioned by supported platform class. The evidence cannot choose a weaker PCR set. The verifier must:

- require the quote's selection to equal the configured selection;
- recompute the quote PCR digest from the supplied PCR values using the TPM-defined ordering and hash algorithm;
- reject missing, duplicate, extra, or malformed PCR values;
- bind the measurement result to an explicit policy version; and
- distinguish a cryptographically valid quote from a platform state that is approved by policy.

A valid quote with unknown or disallowed measurements is rejected. A PCR digest alone is not a boot-event-log validation; event-log replay and baseline management are separate policy work and must not be implied by this profile.

## Signing-key compatibility gate

AEGIS currently verifies agent request signatures with Ed25519 only. TPM 2.0 hardware support must not be assumed for Ed25519. The profile cannot be enabled until AEGIS implements and tests an explicitly supported TPM-compatible agent signing algorithm (initial candidate: RSA or NIST P-256 ECDSA), including:

- server-side signature verification dispatch and strict key-format validation;
- agent-side TPM key creation/use with non-exportable key attributes;
- TPM Name calculation and `TPM2_Certify` verification;
- key rotation and revocation behavior; and
- algorithm-specific interoperability vectors.

The TPM AK's algorithm and the agent signing key's algorithm are separate. An RSA/ECC AK may certify an agent signing key only if the certified key's public area and attributes satisfy the configured policy.

## Implementation constraints

- Use a maintained TPM 2.0 stack (candidate: `tpm2-pytss` backed by `tpm2-tss`) for TPM structure marshaling/unmarshaling and TPM interoperability. The `tpm2-tools` quote/checkquote commands are useful for independent test-vector generation and cross-checking, not as a substitute for AEGIS trust policy.
- Enforce strict input size limits, canonical Base64URL, exact structure consumption (no trailing bytes), supported hash/signature algorithms, and bounded subprocess or TCTI operations.
- Validate the quote and certify attestations independently before evaluating PCR policy.
- Fail closed on missing native libraries, unsupported algorithms, unknown AKs, revoked devices, malformed evidence, timeout, parser errors, and any verifier exception.
- Never fall back to the software test profile.
- Keep the profile disabled by default until independent review and TPM simulator plus physical hardware tests pass.

## Required negative and interoperability tests

- invalid quote signature and invalid certify signature;
- quote/certify signed by different AKs;
- unknown, mismatched, or revoked AK pin;
- wrong attestation type, wrong qualifying data, wrong agent, wrong purpose, and replayed challenge;
- certified key Name mismatch, public-area substitution, exportable/migratable attributes, wrong key usage, unsupported algorithm, and key not bound to the registered agent key;
- altered PCR values, PCR selection downgrade, wrong PCR bank, duplicate/missing/extra PCRs, and disallowed measurements;
- truncated structures, trailing bytes, oversized evidence, invalid Base64URL, parser exceptions, and verifier timeouts;
- valid vectors generated by a TPM 2.0 simulator and independently checked with `tpm2_checkquote`, followed by hardware-in-the-loop vectors on each supported platform class.

## Explicit non-goals

This decision does not implement a TPM verifier, certify a hardware key, validate a firmware baseline, establish manufacturer provenance, or make AEGIS production-ready. The existing provider boundary remains only a dispatch contract. No TPM profile is registered or enabled by this document.
