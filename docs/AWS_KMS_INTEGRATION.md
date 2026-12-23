# Live AWS KMS integration validation

## Purpose and safety boundary

The live integration test is a manually dispatched GitHub Actions workflow:
`.github/workflows/aws-kms-integration.yml`. It exercises the real AWS KMS
API using a dedicated, non-production customer-managed symmetric key and
short-lived GitHub OIDC workload credentials. It is deliberately separate
from ordinary pull-request CI; normal CI continues to use fake KMS clients
and does not require AWS credentials or incur AWS charges.

The test verifies:
- The configured ARN resolves to the exact enabled customer-managed key.
- The key is symmetric and supports encrypt/decrypt.
- A random 32-byte DEK can be wrapped and unwrapped through
  `AwsKmsProvider.from_default_credentials`.
- The fixed AEGIS encryption context is authenticated: changing the context
  causes KMS to reject decryption.

This is a KMS adapter integration test, not a production migration, TPM
hardware test, security certification, or NIS approval.

## GitHub configuration

Create a GitHub Actions Environment named `aws-kms-integration`. Configure
these environment **variables** (not long-lived AWS access-key secrets):

| Variable | Required value |
|---|---|
| `AWS_REGION` | Region containing the dedicated test key |
| `AWS_KMS_TEST_ROLE_ARN` | IAM role ARN trusted for this repository's GitHub OIDC subject |
| `AEGIS_AWS_KMS_TEST_KEY_ARN` | Full ARN of the dedicated customer-managed KMS key |

Optionally add required reviewers and deployment branch restrictions to the
environment. Do not configure a production key or broad account-admin role.

The IAM role trust policy should restrict the GitHub OIDC provider
(`token.actions.githubusercontent.com`) to this repository and the
`aws-kms-integration` environment subject, for example:
`repo:yobi369/AEGIS-CLOUD:environment:aws-kms-integration`.
Use audience `sts.amazonaws.com`.

Grant only the permissions required by this test on the single test key:
- `kms:DescribeKey`
- `kms:Encrypt`
- `kms:Decrypt`

The KMS key policy must also allow the assumed role. Do not grant key creation,
deletion, rotation, policy administration, or account-wide KMS access. Keep
CloudTrail management-event logging enabled for the account/region.

## Running

After the environment variables, OIDC provider, role trust, and key policy
are configured, open **Actions → AWS KMS integration (manual) → Run workflow**.
The workflow uses GitHub OIDC to obtain short-lived credentials and runs only
`tests/test_aws_kms_integration.py`.

The test is skipped by default in normal local and CI test runs unless
`AEGIS_AWS_KMS_INTEGRATION=1` is explicitly set. Never set that flag in a
general pull-request workflow.

## Operational limits

Use an isolated AWS test account where practical, set a small budget alert,
and retain CloudTrail logs. The test performs KMS API calls and may incur
small usage charges. It does not create or delete keys. It does not touch
production data or perform legacy TPM migration. The TPM provider remains
disabled until physical TPM hardware validation is complete.
