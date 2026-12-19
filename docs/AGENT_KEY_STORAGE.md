# Agent signing-key storage

## Scope

CI validates the provider and its tests on the supported Python matrix.

The agent-side OSKeyringEd25519Signer stores Ed25519 private keys in a
supported operating-system key store and signs telemetry messages without
writing private-key bytes to application files. It is separate from the cloud
API, which stores only agent signing public keys.

Supported backend families are native Python keyring integrations for Linux
Secret Service, Windows Credential Manager, and macOS Keychain. The provider
rejects the keyring fail backend and all backends outside this explicit
allowlist. If a supported OS key store cannot be initialized or accessed,
signing fails closed. Do not replace this behavior with plaintext files,
environment variables, or automatic fallback storage.

## Enrolment

1. Provision or rotate an agent through the trusted AEGIS administration CLI.
2. Transfer the one-time credential bundle through an approved encrypted
   secret-delivery channel.
3. On the enrolled agent, import the signing_private_key value using
   OSKeyringEd25519Signer.import_private_key, supplying the agent UUID and
   signing-key UUID.
4. Confirm a test signature against the registered public key.
5. Securely remove temporary handoff copies according to the host's media and
   backup policy.

The bearer token must also be held in an approved OS credential store; this
provider currently covers the Ed25519 signing key only.

## Platform and hardware notes

- Linux Secret Service generally requires an unlocked user session and a
  working D-Bus Secret Service implementation. Headless deployments need a
  deliberately configured supported secret service or a future dedicated
  provider.
- Windows and macOS use their respective native credential/keychain facilities.
- This implementation stores an Ed25519 private-key value in the OS key store.
  It does not claim that the key is hardware-backed or non-exportable.
- TPM-backed Ed25519 support is not universal. A future TPM/HSM provider must
  implement the same SigningProvider interface and prove signing occurs inside
  the hardware boundary without exporting private-key material.
- Until a hardware-backed provider is implemented and independently verified,
  deployments requiring non-exportable keys must not treat this provider as
  satisfying that requirement.

## Operational controls

Restrict the agent service account and OS key-store access. Avoid running the
agent under a broadly shared interactive account. Monitor key-store lock,
unlock, access, and deletion events using platform controls. Rotate keys after
suspected compromise, device transfer, operator departure, or device
re-enrolment. Revoke the old key server-side and verify the replacement before
retiring the previous local key.

A successful key-store read-back proves that the backend retained the value;
it does not prove hardware isolation, backup safety, or resistance to a
compromised privileged host.


## ECDSA P-256 signing

The agent keyring module also provides `OSKeyringECDSAP256Signer` for the
server-registered `ecdsa-p256-sha256` profile. It imports the one-time
DER-encoded PKCS#8 private key into the same allowlisted OS keyring backends,
checks that the key is NIST P-256, verifies key read-back, and signs telemetry
messages with ECDSA/SHA-256. It does not export the private key after import.

This remains OS-keyring storage, not TPM/HSM custody. The class does not claim
hardware non-exportability, device identity, or attestation.
