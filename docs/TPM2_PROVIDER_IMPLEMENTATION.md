# TPM 2.0 provider implementation — staged status

## Implemented foundation

The implementation branch contains server-side primitives for:

- SHA-256 fingerprints for DER SubjectPublicKeyInfo AK pins.
- Resolution of an AK only through a server-owned pin map, rejecting unknown and revoked keys.
- Server-pinned AK Qualified Name storage; this value must come from trusted provisioning, never client evidence.
- Domain-separated SHA-256 qualifying-data derivation bound to organization, agent, challenge ID, a hash of the server-held challenge secret, purpose, profile ID, and exact TPM public-area bytes.
- Strict canonical unpadded Base64URL decoding with size limits.

## Quote-and-certify verifier slice

The optional `tpm2-pytss`-backed verifier now:

- Strictly decodes bounded quote, certify, signature, AK and signing public-area evidence.
- Uses TPM structure unmarshalling and rejects trailing bytes.
- Requires both attestations to carry TPM-generated magic, the expected quote/certify type, the pinned AK Qualified Name and identical expected qualifying data.
- Verifies both signatures against the same server-pinned AK public key.
- Requires a TPM ECC NIST P-256 signing public area, SHA-256 Name algorithm, ECDSA/SHA-256 scheme, and fixedTPM, fixedParent, sensitiveDataOrigin and sign attributes.
- Calculates the TPM Name of the certified signing public area and compares it to the certify attestation.
- Compares quote PCR selection and PCR digest against explicit server-configured policy.
- Fails closed if the optional TPM library is unavailable, trust pin is missing, or policy inputs are incomplete.

Install the optional native TPM binding with `pip install -e ".[tpm2]"`. The package depends on the system TPM2-TSS libraries; this is intentionally not a base application dependency.

## Important assurance limitations

This verifier slice is **not enabled or registered** in the provider dispatcher and does not by itself establish a complete hardware trust chain. In particular:

- AK trust is currently based on a server-provisioned DER public-key pin and Qualified Name; EK certificate chain validation and automated enrollment/provisioning are not implemented.
- PCR policy is an exact server-configured selection/digest comparison; event-log replay and measured-boot policy evaluation are not implemented.
- No physical TPM hardware-in-the-loop validation has been completed.
- TPM primary/child-key creation, reload validation, and protected wrapped-blob persistence/lifecycle are implemented in the adjacent TPM milestones. TPM-resident agent signing and end-to-end signing integration are not implemented.
- The verifier's output is a narrow verified-evidence result, not a production-ready device identity or enrollment decision.

The profile remains unregistered and disabled. There is no fallback to OS keyring or software signing when TPM is required.

## Validation completed

- Isolated CI uses a fresh swtpm instance to generate real TPM quote and certify evidence.
- The verifier is exercised with valid evidence and negative cases for tampered signatures, challenge mismatch, and PCR-policy mismatch.
- The same simulator job exercises the existing ESAPI transport and TPM primary/child-key lifecycle tests.
- Python 3.11/3.12 quality, PostgreSQL migration, and full test suites pass on the integrated stack.

These results validate the software integration against a simulator only. They do not establish physical TPM compatibility, hardware non-exportability, firmware integrity, or a production device trust chain.

## Remaining gates

1. Run physical TPM hardware-in-the-loop tests before any profile enablement.
2. Validate actual TPMT_PUBLIC and AK Qualified Name provisioning against supported physical TPMs.
3. Validate PCR policy against measured-boot event logs and a defined platform profile.
4. Add EK/AK certificate trust and revocation policy where required by the deployment.
