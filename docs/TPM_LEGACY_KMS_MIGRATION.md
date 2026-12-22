# Controlled migration of legacy TPM blobs to AWS KMS envelopes

## What this worker does

`migrate_legacy_agent_tpm_blobs_to_kms` migrates one explicitly selected
organization/agent pair per caller-owned database transaction. It includes
active, superseded, and revoked records so retained history is not stranded.
The old direct-key cipher must be supplied by a trusted operator-controlled
key resolver. The target is the KMS envelope cipher, for example
`TpmKmsEnvelopeCipher(AwsKmsProvider(...), key_id=full_key_arn)`.

The worker does not scan all tenants, fetch secrets, create AWS resources,
delete rows, commit transactions, retire old keys, or enable the TPM provider.

## Required operating sequence

1. Provision and validate a dedicated AWS KMS symmetric customer-managed key
   and a least-privilege workload identity outside this migration.
2. Back up the database and verify a recoverable backup. Preserve the old
   direct encryption key and its recovery procedure.
3. Select one organization and agent explicitly. Run the worker with
   `dry_run=True`. This authenticates every legacy ciphertext, locks the
   owning agent and its retained TPM rows, and makes no KMS calls or changes.
4. Review the non-sensitive report. If preflight raises, stop; do not skip the
   affected record or retire the old key.
5. Run with `dry_run=False` in a fresh transaction. Every legacy blob is
   authenticated, re-encrypted with a fresh random DEK, and that DEK is wrapped
   by the target KMS key. The worker verifies that all retained records now
   have the target key identifier and a non-empty wrapped DEK.
6. Commit only after the report is reviewed. Roll back on any exception.
   Re-running a completed migration is idempotent and reports zero new rows.
7. Independently verify decryption/recovery and backups before any old key
   retirement. Keep old keys available throughout the rollback window.

## Transaction and data guarantees

- One explicit agent per transaction; owning Agent row and all retained TPM
  records are locked.
- No partial ORM mutation occurs until all source records have authenticated
  during the existing staged rewrap operation.
- A mixed or partially enveloped record is rejected instead of guessed at.
- Active/superseded/revoked state, public TPM data, Names, parent Names,
  fingerprints, and lifecycle metadata are preserved.
- Plaintext TPM blobs and DEKs exist transiently in worker memory. Run only in
  a trusted isolated environment; disable unsafe crash dumps and diagnostic
  capture. Never log key material.
- The worker does not commit. The caller must roll back on every exception.

## Example

```python
from aegis_cloud.tpm2_kms_aws import AwsKmsProvider
from aegis_cloud.tpm2_kms_envelope import TpmKmsEnvelopeCipher
from aegis_cloud.tpm2_legacy_migration import (
    migrate_legacy_agent_tpm_blobs_to_kms,
)

provider = AwsKmsProvider.from_default_credentials(
    key_arn="arn:aws:kms:REGION:ACCOUNT_ID:key/KEY_ID",
    region_name="REGION",
)
target = TpmKmsEnvelopeCipher(provider, key_id=provider.key_arn)

# old_keyring must be populated from the approved legacy secret source.
report = migrate_legacy_agent_tpm_blobs_to_kms(
    session,
    organization_id=organization_id,
    agent_id=agent_id,
    old_keyring=old_keyring,
    kms_cipher=target,
    dry_run=True,
)
# Review, then repeat in a new transaction with dry_run=False.
```

## Validation boundary

Unit tests use an in-memory database and a fake KMS provider. They do not
contact AWS or incur cloud charges. This worker is not evidence of successful
migration of any deployed database. Do not run it against production until
the real AWS key, workload identity, database backup, old-key resolver,
rollback plan, and independent recovery verification are approved. TPM
provider activation remains blocked on physical hardware validation. This
work is not NIS certification.
