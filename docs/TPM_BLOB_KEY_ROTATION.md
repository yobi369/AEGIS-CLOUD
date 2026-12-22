# TPM wrapped-blob encryption-key rotation

## Scope

The rewrap operation changes the AES-256-GCM application envelope around stored TPM
private blobs. It does not alter TPM object blobs, TPM Names, public areas, key versions,
or the TPM provider's disabled state.

```python
from aegis_cloud.tpm2_key_rewrap import rewrap_agent_key_blobs
from aegis_cloud.tpm2_key_store import TpmKeyBlobCipher

old_keys = {
    "kms-key-v1": TpmKeyBlobCipher(old_key_bytes, key_id="kms-key-v1"),
}
new_key = TpmKeyBlobCipher(new_key_bytes, key_id="kms-key-v2")

# The caller must lock the owning Agent row before invoking this function.
count = rewrap_agent_key_blobs(
    session,
    organization_id=organization_id,
    agent_id=agent_id,
    old_keyring=old_keys,
    new_cipher=new_key,
)
# Commit only after the enclosing transaction succeeds; otherwise roll back.
```

## Safety and operating procedure

1. Create a new 32-byte key in the external KMS/secret manager and assign a new immutable key ID.
2. Make both the old and new key versions available to the trusted rotation worker.
3. Lock the owning Agent row and run the rewrap operation in a database transaction.
4. The operation locks every retained key record for that tenant and agent, including active,
   superseded, and revoked records. It authenticates every old ciphertext before changing rows.
5. Commit the transaction, then verify each retained record references the new key ID and that
   the active wrapped blob can be decrypted with the new key. Re-load it into the matching TPM
   and verify its public identity before any future use.
6. Keep the old KMS key available until all agents and retained records have been rewrapped,
   backups have been considered, and recovery has been tested. Only then follow the KMS provider's
   controlled retirement procedure.

A missing old key or authentication failure aborts before ORM rows are changed. The caller must
roll back on any exception. The function does not commit, delete old KMS keys, export plaintext,
or log key material. Plaintext exists transiently in process memory during re-encryption; use a
trusted isolated worker and avoid crash dumps or diagnostic logging that could capture memory.

This is not a cloud KMS integration: provider-specific IAM, audit logging, key version retrieval,
rate limits, availability, and disaster recovery remain deployment responsibilities. It is also
not evidence of TPM identity, key non-exportability, physical attestation, or NIS certification.
The TPM provider and attestation profile remain disabled.
