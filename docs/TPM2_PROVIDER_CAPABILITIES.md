# TPM 2.0 provider capability discovery

**Status:** Initial provider-foundation milestone; discovery only.  
**Profile:** `aegis-tpm2-quote-certify-v1` remains disabled.

## What this change does

The local capability probe reports whether the current host appears to have:

- a Linux TPM character-device interface (`/dev/tpmrm0` or `/dev/tpm0`);
- the optional `tpm2-pytss` Python module; and
- the `tpm2_getcap` utility from `tpm2-tools`.

The probe does not open the device, execute TPM commands, create keys, read PCRs,
or generate quote/certify evidence. It is safe to use for diagnostics only.

## What it deliberately does not prove

A detected device node and installed libraries do not establish that a TPM is
functional, provisioned, trusted, or configured with non-exportable keys. They
do not establish that a key was generated inside a TPM. The report therefore
always returns `provider_usable=false` in this milestone.

No attestation profile is registered or enabled by this module. No software
fallback is attempted. Windows TBS and macOS adapters are not implemented and
are reported as unsupported.

## Next implementation gates

1. Add a bounded TPM transport adapter using the maintained `tpm2-pytss` stack.
2. Probe TPM capabilities through the TPM interface and handle unavailable,
   locked, and unsupported devices distinctly.
3. Generate a P-256 signing key with TPM-enforced non-exportable attributes.
4. Export the public area and TPM Name, then create quote and certify evidence.
5. Verify evidence server-side against pinned AK identity, challenge binding,
   exact key identity, and server-controlled PCR policy.
6. Keep the profile disabled until simulator vectors, negative tests, and
   physical-hardware tests pass.

This milestone must not be described as TPM-backed signing or remote attestation.
