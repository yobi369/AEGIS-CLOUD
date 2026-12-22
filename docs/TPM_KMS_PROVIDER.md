# External KMS key-provider integration boundary

## Current scope

TpmBlobCipherResolver resolves the immutable encryption_key_id stored on each TPM key
record through an injected TpmBlobDataKeyProvider. It validates that the provider returned
the exact requested version and exactly 32 bytes of AES-256 key material, then creates a
short-lived TpmKeyBlobCipher. Key material is not cached by the resolver, written to
the database, logged, or replaced by a local fallback.

This is a provider-neutral integration contract, not a completed AWS KMS, Azure Key Vault,
or Google Cloud KMS adapter. A deployment adapter must use workload identity (or an
equivalent managed identity), least-privilege access, provider-side audit logs, immutable
version identifiers, bounded retries/timeouts, and documented availability behavior.
Do not put cloud credentials or key bytes in source control, environment files, CI logs,
or application telemetry.

## Adapter contract

Implement TpmBlobDataKeyProvider.resolve_data_key(key_id) and return the exact pair
(resolved_key_id, key_material). The provider must retrieve a versioned 256-bit data
key from an approved external key-management service. The resolver rejects version
substitution, missing keys, provider errors, and malformed key material. It performs
no fallback and no local key generation.

Use the resolver for every stored record by its encryption_key_id. For rotation,
resolve every old immutable version and the new immutable version before invoking
rewrap_agent_key_blobs; retain old versions until retained records, backups, and
recovery procedures have been verified. Keep the database transaction caller-owned.

## Important distinction: KMS master keys vs data keys

The current database schema stores the AES-GCM nonce/ciphertext and external key ID,
but does not store a KMS-encrypted data-key ciphertext. Therefore an adapter must only
be used with an approved external service that securely stores/returns the versioned
32-byte data key under its own access controls. This contract does not claim native
KMS envelope encryption using GenerateDataKey/wrapped data keys. A future native
KMS integration requires a schema migration to persist the encrypted data-key envelope,
plus authenticated binding of that envelope to tenant, agent, record, and key version.

## TPM and assurance boundary

This change does not instantiate or register a TPM provider, load TPM objects, alter TPM
identity, or enable an attestation profile. Physical TPM validation remains a separate
gate. This work is not NIS certification or evidence of production deployment.
