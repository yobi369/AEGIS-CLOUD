# TPM 2.0 ESAPI transport boundary

**Status:** Read-only transport milestone; not an attestation provider.  
**Profile:** `aegis-tpm2-quote-certify-v1` remains disabled.

## What this change adds

The optional `tpm2` extra installs the maintained `tpm2-pytss` bindings.
`Tpm2PytssTransport` requires an explicit TCTI configuration and uses ESAPI
to issue one read-only `TPM2_GetCapability(ALGS)` request, capped at 64
algorithm properties. The ESAPI context is closed after the request.

An explicit TCTI is required because ESAPI can otherwise select a default
transport. The adapter does not silently retry another device, select a
simulator, or fall back to software. The caller must deliberately configure
the intended transport (for example, `device:/dev/tpmrm0` on a Linux host
where the device TCTI is installed).

## CI simulator validation

The `tpm2-swtpm` CI job installs the native TSS libraries and an isolated
`swtpm` TPM 2.0 simulator, starts it with a fresh state directory, and uses
the explicit TCTI `swtpm:host=127.0.0.1,port=2321`. It first checks simulator
readiness with `tpm2-tools`, then runs
`tests/test_tpm2_swtpm_integration.py` so the Python binding performs the
capability request through the actual ESAPI/TCTI stack.

The integration test skips in ordinary environments unless
`AEGIS_TPM2_TEST_TCTI` is explicitly set. It never chooses a default TCTI.
The simulator job validates software integration only; it is not a substitute
for physical TPM testing.

## Limits

- The probe confirms only that a TPM capability response was received.
- It does not validate the returned algorithm list or prove device identity.
- It does not create or load keys, inspect key attributes, read PCRs, quote,
  certify, or verify evidence.
- A failed transport query raises an error; it does not switch transports.
- The adapter makes one bounded-size capability request, but does not claim
  a hard wall-clock timeout. TCTI/native-library timeout behavior depends on
  the selected native transport configuration.
- A successful probe does not set `provider_usable` to true.
- A passing simulator job does not establish physical TPM compatibility,
  non-exportability, manufacturer provenance, or remote-attestation security.

Install native `tpm2-tss` libraries and the optional Python extra before using
this adapter. The Python binding depends on native ESAPI and TCTI libraries;
installing the Python package alone may not be sufficient.

## Next gates

1. Add read-only TPM property parsing and explicit manufacturer/vendor
   diagnostics without treating them as trust.
2. Implement TPM P-256 key creation with verified restricted attributes,
   TPM Name/public-area checks, and non-exportability tests.
3. Implement quote and certify evidence generation and server verification
   against pinned AK identity, challenge binding, exact key identity, and
   server-controlled PCR policy.
4. Keep the profile disabled until negative tests, simulator vectors, and
   physical-hardware tests pass.

This milestone must not be described as TPM-backed signing, hardware identity
verification, remote attestation, or institutional certification.
