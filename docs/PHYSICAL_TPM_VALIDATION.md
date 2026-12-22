# Physical TPM 2.0 validation runbook

## Purpose and safety boundary

This runbook establishes a repeatable, evidence-producing first gate for supported
physical Linux TPM 2.0 devices. It is deliberately read-only. The harness does not
create, load, evict, or delete TPM objects; change PCRs; provision an EK or AK;
produce attestation evidence; alter firmware; or register an attestation provider.

**The TPM provider and profile remain disabled.** Passing this probe is not approval
to enable either one and is not a production assurance or NIS certification claim.

## 1. Prepare a physical test host

Use a host with a discrete or firmware TPM 2.0 that is physically present and enabled
in firmware. Record the host make/model, firmware/BIOS version, TPM vendor/model,
TPM firmware version, Linux distribution/kernel, and test operator in the test
record maintained by the operator. Do not run this against swtpm or another emulator.

Install the distribution packages providing `tpm2-tools` and the TPM2-TSS device
TCTI. Confirm that the kernel exposes `/dev/tpmrm0` (preferred) or `/dev/tpm0`.
Run with the least privilege needed to access that device; do not change device
permissions globally just to make the test pass.

## 2. Run the read-only probe

From the repository root:

```bash
python scripts/physical_tpm_probe.py \
  --tcti device:/dev/tpmrm0 \
  --output evidence/physical-tpm-probe.json
```

If the resource-manager device is unavailable but the raw device is approved for
the test host, use `device:/dev/tpm0`. The harness refuses simulator TCTIs and
requires an explicit device transport.

The harness executes only these read-only `TPM2_GetCapability` queries:

- `tpm2_getcap algorithms`
- `tpm2_getcap properties-fixed`
- `tpm2_getcap pcrs`

The JSON records the exact transport, probe outcomes, durations, and SHA-256
digests of bounded command output. It intentionally does not copy raw TPM output
into the report. A non-zero exit means at least one probe failed; preserve the
report and investigate the device/TCTI/tooling before proceeding.

## 3. Required follow-on hardware validation (not automated by this probe)

A successful capability probe is only a transport/device smoke test. The following
must be completed and reviewed separately before any TPM profile can be considered:

1. **AK provisioning and identity:** provision an AK under an approved ceremony;
   validate its TPM public area, Name, Qualified Name, attributes, and provenance.
   Verify that the server-side pin and Qualified Name originate from trusted
   provisioning, not from agent-supplied evidence.
2. **Quote and certify:** on the physical TPM, generate fresh challenge-bound quote
   and certify evidence using the intended AK and child signing key. Verify both
   signatures against the pinned AK and check the certified key Name against the
   exact public area. Include malformed, stale, replayed, wrong-agent, and
   tampered-evidence negative cases.
3. **PCR policy:** capture the selected PCR values and the platform's measured-boot
   event log. Replay the event log with an independently reviewed tool and compare
   the resulting measurements with a documented platform-specific policy. A raw
   PCR digest match alone is not event-log validation.
4. **Key lifecycle:** validate child-key creation, reload after process restart,
   signing, rotation, revocation, and inability to use a revoked key. Confirm
   non-exportability using an appropriate physical-device test and documented
   TPM attributes; do not infer it from simulator results.
5. **Failure behavior:** test unavailable device, permission denial, TPM reset,
   malformed context, unsupported algorithms, PCR mismatch, AK pin revocation,
   timeout, and interrupted operations. All required-TPM paths must fail closed;
   there must be no OS-keyring/software-signing fallback.
6. **Evidence and review:** retain sanitized command output, tool versions,
   device/firmware identifiers, test vectors, expected/actual outcomes, operator
   sign-off, and independent reviewer approval. Protect reports as operational
   security evidence and remove secrets or private identifiers before sharing.

## 4. Exit criteria

The physical validation gate is complete only after the above tests pass on each
supported physical TPM/platform combination, results are reproducible, and the
AK trust, PCR policy, EK/AK certificate/revocation requirements, and operational
key-management design are approved.

Until then:

- The TPM verifier/provider stays unregistered and disabled.
- No automatic provider selection or software fallback is permitted for a
  TPM-required policy.
- swtpm results remain software-integration evidence only.
- The read-only probe result must be described as a capability/transport check,
  never as successful hardware attestation.


## Windows 11 read-only status probe

For Windows 11 hosts, the repository also provides a read-only status probe that
uses the built-in TPM management cmdlet. It does not provision, clear, enable,
disable, or otherwise change TPM state.

Run from the repository root in PowerShell:

```powershell
python .\\scripts\\physical_tpm_probe_windows.py `
  --output evidence\\physical-tpm-windows.json
```

The script invokes `Get-Tpm` with PowerShell non-interactive/no-profile flags,
records a small allowlist of status fields (presence, readiness, manufacturer
identifier/version, and selected management state), and stores hashes rather
than raw command output. It does not request endorsement-key material or perform
cryptographic attestation. A successful result means Windows reports a TPM as
present; it is not proof of a discrete TPM, non-exportable keys, trusted AK
provenance, quote/certify validity, PCR policy compliance, or NIS certification.

If the probe reports `NOT_VALIDATED`, preserve the JSON report and check that
Windows PowerShell and the TPM management provider are available. If it reports
`READ_ONLY_PROBES_FAILED` with `TpmPresent: false`, check firmware settings
and Windows TPM visibility before repeating the test. Do not clear or reset the
TPM as part of this validation step.
