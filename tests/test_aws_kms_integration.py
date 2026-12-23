"""Opt-in live AWS KMS integration test.

This test is intentionally excluded from normal CI. It requires a dedicated,
non-production symmetric KMS key and short-lived workload identity credentials.
"""
from __future__ import annotations

import os

import pytest

from aegis_cloud.tpm2_kms_aws import AwsKmsProvider

pytestmark = pytest.mark.skipif(
    os.getenv("AEGIS_AWS_KMS_INTEGRATION") != "1",
    reason="live AWS KMS integration is opt-in and must use a dedicated test key",
)


def test_live_kms_envelope_round_trip_and_context_binding() -> None:
    # boto3/botocore are optional dependencies, so import them only after the
    # opt-in gate has allowed this test to execute.
    import boto3
    from botocore.exceptions import ClientError

    key_arn = os.environ["AEGIS_AWS_KMS_TEST_KEY_ARN"]
    region = os.environ["AWS_REGION"]
    if ":key/" not in key_arn or ":alias/" in key_arn:
        pytest.fail("integration requires a full dedicated KMS key ARN, not an alias")

    client = boto3.client("kms", region_name=region)
    metadata = client.describe_key(KeyId=key_arn)["KeyMetadata"]
    assert metadata["Arn"] == key_arn
    assert metadata["KeyManager"] == "CUSTOMER"
    assert metadata["KeySpec"] == "SYMMETRIC_DEFAULT"
    assert metadata["KeyUsage"] == "ENCRYPT_DECRYPT"
    assert metadata["Enabled"] is True

    provider = AwsKmsProvider.from_default_credentials(
        key_arn=key_arn,
        region_name=region,
    )
    plaintext_dek = os.urandom(32)
    resolved_key_id, wrapped_dek = provider.wrap_data_key(key_arn, plaintext_dek)

    assert resolved_key_id == key_arn
    assert wrapped_dek
    assert wrapped_dek != plaintext_dek
    assert provider.unwrap_data_key(resolved_key_id, wrapped_dek) == plaintext_dek

    # The fixed AEGIS encryption context is authenticated by KMS. A different
    # context must not decrypt the ciphertext, even with the same key ARN.
    with pytest.raises(ClientError) as exc_info:
        client.decrypt(
            KeyId=key_arn,
            CiphertextBlob=wrapped_dek,
            EncryptionContext={
                "aegis-purpose": "different-purpose",
                "aegis-envelope-format": "v1",
            },
        )
    assert exc_info.value.response["Error"]["Code"] == "InvalidCiphertextException"
