# AWS KMS adapter for TPM-blob DEK envelopes

## Scope

`AwsKmsProvider` implements the provider-neutral `TpmBlobKmsProvider`
contract using AWS KMS symmetric customer-managed keys. It wraps only the
32-byte per-blob AES-256 DEK; TPM private blobs remain encrypted locally with
AES-256-GCM by `TpmKmsEnvelopeCipher`.

The adapter pins a full KMS key ARN and rejects aliases and key substitution.
AWS KMS returns opaque ciphertext and the key ARN. The KMS encryption context
is fixed to the AEGIS TPM-blob DEK purpose and envelope format. The application
AES-GCM AAD separately binds each record to organization, agent, record ID,
and record version.

## Key identity and rotation semantics

An AWS KMS key ARN is a stable key-resource identifier, not an immutable
backing-key-material version identifier. AWS KMS automatic rotation changes
backing key material while retaining the ability to decrypt ciphertext created
under earlier backing material. The stored `encryption_key_id` therefore
identifies the exact KMS key resource ARN, not a material-version number.
Aliases are rejected so a mutable alias cannot silently redirect operations.

If a future deployment requires independently addressable key-material
versions or explicit per-record KEK migration, it must introduce a versioned
key resource strategy and preserve old key ARNs until all records and backups
are verified. Do not claim that automatic KMS rotation provides a separately
addressable version ID.

## Identity, permissions, and network behavior

Use the AWS SDK default credential chain with workload identity (for example,
OIDC web identity, ECS task role, or EC2 instance role). Do not place long-lived
AWS access keys in AEGIS configuration, source code, CI variables, or database
records. The adapter factory configures 2-second connection timeout,
5-second read timeout, and standard SDK retries with a maximum of three
attempts. Access denied, invalid ciphertext, and invalid key configuration
remain fail-closed errors.

The workload role should be scoped to `kms:Encrypt` and `kms:Decrypt` on the
single configured key ARN, with no key-administration permissions. Key policy
and IAM policy must both permit the intended workload principal. Enable AWS
CloudTrail management-event logging for KMS API calls and protect log retention
and access independently.

## Installation and construction

Install the optional extra:

```bash
pip install "aegis-cloud[aws-kms]"
```

Construct the provider with a full key ARN and an explicit region:

```python
from aegis_cloud.tpm2_kms_aws import AwsKmsProvider
from aegis_cloud.tpm2_kms_envelope import TpmKmsEnvelopeCipher

provider = AwsKmsProvider.from_default_credentials(
    key_arn="arn:aws:kms:REGION:ACCOUNT_ID:key/KEY_ID",
    region_name="REGION",
)
cipher = TpmKmsEnvelopeCipher(provider, key_id=provider.key_arn)
```

The factory uses the SDK default credential chain; it does not accept static
credentials. The example does not create a KMS key, grant permissions, or
activate the TPM provider.

## Validation boundaries

Unit tests use a fake KMS client and do not contact AWS or incur cloud charges.
A real AWS integration test remains a separately gated deployment validation
that requires an explicitly provisioned test key, workload role, and isolated
AWS account. Never use production keys in CI. TPM provider registration remains
disabled pending physical hardware validation. This work is not NIS
certification or production approval.
