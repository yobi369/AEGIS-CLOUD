# TPM 2.0 provider implementation — staged status

## Implemented foundation

The initial implementation branch adds three reusable server-side primitives:

- SHA-256 fingerprints for DER SubjectPublicKeyInfo AK pins.
- Resolution of an AK only through a server-owned pin map, rejecting unknown and revoked keys.
- Domain-separated SHA-256 qualifying-data derivation bound to organization, agent, challenge ID, a hash of the server-held challenge secret, purpose, profile ID, and the exact TPM public-area bytes for the agent signing key.
- Strict canonical unpadded Base64URL decoding with size limits.

The qualifying-data output is exactly 32 bytes for use as TPM2B_DATA. The challenge secret itself is never serialized into the evidence or qualifying-data payload.

## Explicitly not implemented yet

This is **not** a TPM verifier and does not establish hardware assurance. It does not yet:

- parse TPM2B_ATTEST / TPMS_ATTEST with tpm2-pytss;
- verify TPMT_SIGNATURE values over the exact attestation bytes;
- validate quote and certify attestation types, qualifiedSigner, extraData, or same-AK binding;
- calculate TPM Names from TPMT_PUBLIC;
- enforce fixedTPM, fixedParent, sensitiveDataOrigin, signing attributes, or P-256 scheme;
- validate PCR selection, PCR digest, measurement policy, or event logs;
- create or use a non-exportable TPM agent signing key.

The provider remains unregistered and disabled. These primitives cannot return VerifiedAttestationClaims and cannot be used to enroll an agent. No fallback to OS keyring or software signing is permitted when TPM is required.

## Next implementation gate

Implement the TPM2_Pytss-backed parser and verifier against authoritative TCG structures, then add simulator vectors and negative tests. Physical TPM hardware-in-the-loop tests remain a separate required gate before enabling the profile.
