# TPM 2.0 ESAPI transport boundary

**Status:** TPM transport, property diagnostics, transient primary validation, and wrapped P-256 child create/reload validation; not an attestation provider.  
**Profile:** `aegis-tpm2-quote-certify-v1` remains disabled.

## What this change adds

The optional `tpm2` extra installs the maintained `tpm2-pytss` bindings.
`Tpm2PytssTransport` requires an explicit TCTI configuration and uses ESAPI
for bounded read-only TPM capability and fixed-property requests. The ESAPI
context is closed after each request.

The fixed-property probe requests at most 64 properties beginning at
`TPM2_PT_FAMILY_INDICATOR`. It reports raw property identifiers and values,
plus decoded manufacturer/family strings and firmware version words when
present. These are device-reported diagnostics only: they are not authenticated,
not independently validated, and must never be used as a trust decision or
manufacturer-provenance claim.

An explicit TCTI is required because ESAPI can otherwise select a default
transport. The adapter does not silently retry another device, select a
simulator, or fall back to software. The caller must deliberately configure
the intended transport (for example, `device:/dev/tpmrm0` on a Linux host
where the device TCTI is installed).


## TPM P-256 primary-key provisioning boundary

`Tpm2P256PrimaryKeyProvisioner` creates a transient ECC P-256 primary signing
key through the explicitly configured TCTI. The template requires SHA-256
Names, ECDSA/SHA-256, and the `fixedTPM`, `fixedParent`,
`sensitiveDataOrigin`, `userWithAuth`, and `signEncrypt` object attributes.
It reads the public area back with `TPM2_ReadPublic`, compares the returned
public area and TPM Name with the independently calculated public-area Name,
checks the curve, scheme, hash, public point length, and required attributes,
then flushes the transient handle before closing ESAPI.

Only public metadata is returned. No private key material or persistent TPM
handle is exported. This is a hierarchy-derived primary-key provisioning
milestone, not yet a durable per-agent child-key lifecycle. The fixed-attribute
checks are evidence about the TPM-reported public template; simulator success
does not prove physical hardware non-exportability or protect against a
compromised TPM/firmware/host.

The P-256 primary-key operation is exercised in the isolated `swtpm`
integration job. The profile remains disabled and the report's
`provider_usable` value remains false.

## TPM P-256 child-key lifecycle boundary\n\n`Tpm2P256ChildKeyProvisioner` recreates a restricted-decrypt RSA storage primary from the owner hierarchy, creates a P-256 ECDSA/SHA-256 signing child, loads the returned TPM-wrapped private blob, and reads the child public area back. It checks the public blob, TPM Name, curve, scheme, hash, required fixed-key attributes, and public-point lengths. Both transient child and parent handles are flushed. The result contains the opaque TPM-wrapped private blob and public metadata; it never contains a plaintext private scalar.\n\nThe wrapped private blob remains sensitive: it must be access-controlled, integrity-protected, associated with the correct TPM hierarchy/parent template, and never written to logs. This milestone does not implement database persistence, blob encryption outside the TPM, key rotation/revocation, signing, device migration, backup/recovery, or provider activation. A simulator reload proves only software-stack interoperability, not hardware non-exportability or production key custody. `provider_usable` remains false.\n\n## CI simulator validation

The `tpm2-swtpm` CI job installs the native TSS libraries and an isolated
`swtpm` TPM 2.0 simulator, starts it with a fresh state directory, and uses
the explicit TCTI `swtpm:host=127.0.0.1,port=2321`. It checks simulator
readiness with `tpm2-tools`, then runs
`tests/test_tpm2_swtpm_integration.py` so the Python binding performs both
the algorithm-capability and fixed-property requests through the actual
ESAPI/TCTI stack.

The integration test skips in ordinary environments unless
`AEGIS_TPM2_TEST_TCTI` is explicitly set. It never chooses a default TCTI.
The simulator job validates software integration only; it is not a substitute
for physical TPM testing.

## Limits

- The probes confirm only that bounded TPM capability/property responses were received.
- Reported manufacturer and firmware values are unauthenticated diagnostics.
- The adapter does not create or load keys, inspect key attributes, read PCRs,
  quote, certify, or verify evidence.
- A failed transport query raises an error; it does not switch transports.
- The adapter does not claim a hard wall-clock timeout. TCTI/native-library
  timeout behavior depends on the selected native transport configuration.
- A successful probe does not set `provider_usable` to true.
- A passing simulator job does not establish physical TPM compatibility,
  non-exportability, manufacturer provenance, or remote-attestation security.

Install native `tpm2-tss` libraries and the optional Python extra before using
this adapter. The Python binding depends on native ESAPI and TCTI libraries;
installing the Python package alone may not be sufficient.

## Next gates

1. Implement TPM P-256 key creation with verified restricted attributes,
   TPM Name/public-area checks, and non-exportability tests.
2. Implement quote and certify evidence generation and server verification
   against pinned AK identity, challenge binding, exact key identity, and
   server-controlled PCR policy.
3. Keep the profile disabled until negative tests, simulator vectors, and
   physical-hardware tests pass.

This milestone must not be described as TPM-backed signing, hardware identity
verification, remote attestation, or institutional certification.
