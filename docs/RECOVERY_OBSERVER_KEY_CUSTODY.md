# Recovery observer key custody

**Status:** A local Ed25519 signing adapter backed by systemd runtime credentials is implemented. It is not a remote KMS, HSM, TPM, host inventory collector, or recovery worker.

## Trust boundary

The recovery inventory verifier accepts a public key explicitly pinned to an observer identity. The corresponding private key must remain outside the AEGIS database, application environment, repository, and tenant/guest boundary.

SystemdCredentialEd25519Signer implements the existing recovery signer protocol. It reads a raw 32-byte Ed25519 private key from a systemd credential directory at signing time. It does not accept private-key bytes from environment variables or application settings and does not cache key material between calls.

## Credential requirements

- Provision credentials with systemd LoadCredential= or LoadCredentialEncrypted=.
- Use a dedicated non-root observer service identity.
- Credential directory must be absolute, owned by the service UID, and inaccessible to group/other users.
- Credential file must be a regular file, not a symlink, owned by the service UID, have no group/other permissions or write bits, and contain exactly 32 raw Ed25519 private-key bytes.
- Map each public key ID to a credential filename in deployment configuration. The filename is restricted to a single safe path component; directory traversal is rejected.
- Do not put key bytes, encoded private keys, or passphrases in .env, systemd environment directives, command-line arguments, logs, or database rows.
- Keep the corresponding public key registered and bound to the expected observer ID before issuing attestations.

A service may use a systemd credential stanza such as:

    LoadCredentialEncrypted=observer-key-v1:/etc/credstore.encrypted/aegis-observer-key-v1

The credential directory supplied to the signer must be the runtime directory exposed to that specific service by systemd. Verify its ownership and mode on the target distribution before deployment; the adapter intentionally rejects unexpected permissions rather than silently weakening its checks.

## Rotation procedure

1. Generate the replacement Ed25519 key outside the application process in the approved key-provisioning environment.
2. Register the new public key under a new key ID, bound to the same observer identity and validity window.
3. Provision the encrypted systemd credential and deploy both old and new key-ID mappings.
4. Restart the observer service, issue a test attestation with the new key ID, and verify it using the independently registered public key and a fresh one-time challenge.
5. Switch active signing to the new key ID. Keep the old public key valid only for the approved overlap period.
6. Revoke the old public key through the audited key-management path, then remove the old credential from the next service deployment.
7. Record the rotation evidence and retain the public-key and deployment audit trail.

Do not reuse a key ID for new key material. Do not revoke the old key until the new key has been verified end to end.

## Memory and assurance limitations

The adapter wipes its mutable read buffer on exit, but Python and the cryptographic library may make internal copies that cannot be reliably zeroized. A process compromise can therefore expose a key while it is loaded. Systemd encrypted credentials protect provisioning and storage at rest; they do not provide hardware-backed isolation from the running service or its host administrator.

For stronger production assurance, replace or wrap this adapter with an independently reviewed KMS/HSM/TPM signer implementing the same protocol. The host-local adapter is not a substitute for hardware-backed custody where policy requires it.

## What this does not do

- It does not collect /proc, cgroup, namespace, TAP, job-directory, or overlay state.
- It does not create or verify recovery challenges.
- It does not clear host quarantine or change broker job state.
- It does not dispatch jobs, delete resources, or execute Firecracker.
- It does not prove host isolation or teardown.

Real-host credential permissions, service isolation, key rotation, recovery, and compromise-response drills remain part of the later Linux/KVM practical validation.
