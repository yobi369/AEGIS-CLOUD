# Hardware-backed agent keys and device attestation — design decision

**Status:** Design baseline only; no hardware provider or attestation verifier is implemented.
**Parent milestone:** OS-native agent signing-key storage (PR #45).

## Decision

Keep the existing `SigningProvider` boundary, but do not treat an OS keyring as proof of hardware protection. Hardware support must be a separately selectable provider with an explicit capability report. A provider must never silently fall back to software or an OS keyring when hardware is unavailable.

Do not assume TPM 2.0 devices support Ed25519. The current AEGIS telemetry verifier accepts Ed25519 only. Hardware-backed deployment therefore requires an explicit, versioned signature-algorithm migration before a TPM/HSM provider can be used. Algorithm choice must be negotiated or provisioned by policy, never inferred from a client-supplied untrusted header.

## Trust boundaries

1. **Device identity:** an enrollment authority binds an agent identity to a device attestation identity after validating its certificate chain and evidence.
2. **Key identity:** the device generates the telemetry signing key inside the hardware boundary. The private key must be marked non-exportable by the provider and must never be imported from a plaintext handoff bundle.
3. **Attestation:** a fresh server challenge is included in the attestation evidence. The verifier validates the attestation signature, trust chain, challenge, device/platform claims, key attributes, and policy. A self-reported boolean such as `hardware_backed=true` is not evidence.
4. **Telemetry signing:** the provider signs the existing canonical AEGIS message using the enrolled key. The server verifies the signature using the algorithm recorded for that key.
5. **Lifecycle:** key replacement, device re-enrollment, revocation, and attestation-policy changes are audited and invalidate prior trust where policy requires.

## Required enrollment protocol

- The server issues a cryptographically random, single-use, short-lived challenge bound to the authenticated agent, intended key purpose, and enrollment transaction.
- The device generates a key pair in its TPM/HSM/secure element. The provider returns the public key and platform-specific attestation evidence; it does not return private key bytes.
- The attestation verifier validates the challenge and evidence against configured roots, revocation information, permitted firmware/PCR policy, and key attributes.
- The server confirms that the attested public key is the same key registered for telemetry signing, or validates a cryptographically bound certification statement linking the two keys.
- Enrollment is committed only after all checks succeed. Challenges are consumed atomically; replay, stale evidence, unknown roots, unsupported algorithms, missing measurements, and verifier outages fail closed.
- The server issues a key identifier and records algorithm, provider class, attestation format, trust-policy version, evidence digest, verification time, and device identity reference. Do not persist raw attestation blobs indefinitely without a defined privacy and retention policy.

## Provider contract

A future hardware provider must expose, at minimum:

- Supported signature algorithms and key sizes.
- Whether key generation is hardware-resident and whether private-key export is technically blocked.
- Key generation, public-key export, signing, and deletion operations.
- Attestation evidence creation and the exact format/version emitted.
- Explicit errors for unavailable hardware, locked device, unsupported algorithm, policy rejection, and attestation failure.

The cloud verifier must be independent from the device provider. It must not trust a provider's local success response as proof of attestation.

## Algorithm migration requirements

- Add a server-side algorithm identifier to each registered signing key and preserve existing Ed25519 agents during migration.
- Dispatch verification only from the server-stored algorithm identifier and key record.
- Define and test one hardware-compatible algorithm profile before implementation (for example, an approved ECDSA profile where supported by the target TPM/HSM).
- Specify canonical signature encoding, curve/hash parameters, key validation, signature malleability handling, and test vectors.
- Reject unknown algorithms and downgrade attempts. Do not accept a weaker algorithm because a client requests it.
- Migrate existing agents with overlapping key validity only where operationally safe; otherwise require a coordinated cutover and explicit rollback plan.

## Security and operational acceptance criteria

- Hardware-generated private keys cannot be exported through the provider API or routine operating-system interfaces.
- A verifier test suite rejects wrong challenges, replay, expired challenges, untrusted roots, invalid signatures, altered measurements, disallowed firmware/PCR state, mismatched public keys, unsupported algorithms, and revoked device identities.
- Positive tests use genuine hardware-backed evidence from each supported device family. Mock evidence is useful for unit tests but is not production acceptance.
- Provider failure and attestation-verifier failure both fail closed.
- Enrollment, rotation, revocation, policy changes, and failed attestation attempts produce tenant-scoped audit events without logging secrets.
- Document supported hardware models, firmware requirements, recovery, device replacement, key revocation, and fleet rollout.
- Complete independent security review and hardware-in-the-loop testing before claiming production hardware protection.

## Explicit non-goals

This design does not implement a TPM/HSM provider, remote attestation verifier, mTLS, fleet orchestration, or a production trust-root service. No hardware-backed status may be shown to operators until evidence is verified server-side. The existing OS keyring provider remains a software-key-storage option and does not satisfy non-exportable hardware-key requirements.
