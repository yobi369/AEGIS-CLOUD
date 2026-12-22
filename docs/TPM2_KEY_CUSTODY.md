# TPM child-key protected persistence and lifecycle

## Scope

Migration `0012_tpm_agent_keys` adds tenant-bound records for TPM-wrapped P-256 child keys. The TPM private blob is encrypted again with AES-256-GCM before it enters the database. The encryption key is supplied by an external KMS/secret manager at runtime using `AEGIS_TPM_BLOB_ENCRYPTION_KEY` (base64-encoded 32-byte key) and `AEGIS_TPM_BLOB_ENCRYPTION_KEY_ID`. There is no development default or plaintext fallback.

The authenticated additional data binds ciphertext to the organization, agent, key-record ID, and key version. Moving ciphertext between agents, tenants, records, or versions fails authentication. The database stores only ciphertext, nonce, external key identifier, public metadata, TPM Name, parent Name, fingerprint, and lifecycle timestamps.

## Lifecycle controls

- `persist_active_key` stores a validated child-key report and refuses a second active key. Callers must lock the owning agent row and commit/rollback the surrounding transaction.
- A partial unique index enforces at most one active TPM key per agent at the database layer.
- `load_active_wrapped_blob` returns only the active record's TPM-wrapped blob after authenticated decryption. The caller must load it into the matching TPM and validate the returned public identity before use.
- `revoke_active_key` requires a reason and preserves the encrypted blob and metadata for audit/forensic retention.
- `rotate_active_key` requires an existing active key, inserts the replacement under a new monotonically increasing version, and marks the previous record superseded in the caller-owned transaction. A failed transaction must be rolled back so the old key remains active.

## Operational requirements and limits

The external encryption key must be held by a KMS/HSM or deployment secret manager, rotated under a documented key-version policy, and never committed to source control, written to logs, or placed in the database. Loss of the external key makes stored blobs unavailable. Restoring a database backup without the matching external key does not restore key availability.

This is application-level envelope encryption, not proof of TPM identity or hardware non-exportability. The parent Name must be captured from and checked against the target TPM by the provisioning caller. This milestone does not provide TPM migration, key backup, KMS integration, rotation, signing, attestation verification, or provider activation. `provider_usable` remains false.
