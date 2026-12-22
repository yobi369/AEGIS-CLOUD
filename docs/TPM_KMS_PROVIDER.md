# External KMS envelope encryption for TPM-wrapped blobs

## Native envelope flow

The KMS envelope path uses a fresh random 256-bit data-encryption key (DEK) for each
TPM-wrapped blob. The application encrypts the blob with AES-256-GCM and tenant/agent/
record/version-bound associated data. It asks the external KMS to wrap the DEK under an
immutable KEK version. The database stores the AES-GCM nonce/ciphertext, the immutable
KMS key-version ID, and the opaque wrapped DEK in tpm_agent_keys.wrapped_data_key.
Plaintext DEKs exist only transiently in process memory.

TpmKmsEnvelopeCipher implements this flow through TpmBlobKmsProvider.wrap_data_key and
unwrap_data_key. A concrete adapter should map these operations to the provider's native
Encrypt/Decrypt or wrap/unwrap APIs. It must use workload identity, least-privilege IAM,
provider audit logging, exact immutable key-version identifiers, bounded timeouts, and
provider-specific retry rules. Never log plaintext DEKs, wrapped DEKs, credentials, or
TPM private blobs.

## Database migration and legacy records

Migration 0013 adds nullable wrapped_data_key. Nullable is intentional: rows created by
the earlier direct-key format remain identifiable and are not silently reinterpreted.
TpmKmsEnvelopeCipher refuses to decrypt a record without a wrapped DEK. Legacy rows must
be explicitly migrated by a controlled worker that can resolve their old direct encryption
key, decrypt and authenticate each blob, then re-encrypt it using a fresh per-record DEK
and persist the wrapped DEK in the same database transaction. Do not drop or retire old
keys until all rows and backups have been verified.

## Rotation

For a KEK rotation, unwrap each record's DEK using its recorded immutable old KEK version,
then wrap that same DEK under the new KEK version and update the wrapped DEK and key ID.
The TPM private blob need not be decrypted or re-encrypted for a pure KEK rewrap. Keep
the transaction caller-owned, lock tenant/agent records, stage all successful wraps before
mutating ORM rows, and roll back on any provider failure. Re-encrypting the data blob with
a new DEK is a separate operation.

## Security boundaries

This is a provider-neutral KMS integration contract, not a completed AWS KMS, Azure Key
Vault, or Google Cloud KMS adapter. A deployment adapter and integration tests against
the selected provider remain required. The current TPM provider and attestation profile
remain disabled pending physical TPM hardware validation. This work does not establish
NIS certification or production readiness.
