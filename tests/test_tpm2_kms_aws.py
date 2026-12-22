from __future__ import annotations

import pytest

from aegis_cloud.tpm2_key_store import TpmKeyStoreError
from aegis_cloud.tpm2_kms_aws import AwsKmsProvider

KEY_ARN = "arn:aws:kms:af-south-1:123456789012:key/12345678-1234-1234-1234-123456789012"
CONTEXT = {
    "aegis-purpose": "tpm-blob-data-encryption-key",
    "aegis-envelope-format": "v1",
}


class FakeAwsKmsClient:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []
        self.dek = b"d" * 32
        self.ciphertext = b"aws-kms-ciphertext"

    def encrypt(self, **kwargs):
        self.calls.append(("encrypt", kwargs))
        return {"KeyId": KEY_ARN, "CiphertextBlob": self.ciphertext}

    def decrypt(self, **kwargs):
        self.calls.append(("decrypt", kwargs))
        return {"KeyId": KEY_ARN, "Plaintext": self.dek}


def test_aws_kms_wrap_unwrap_uses_pinned_key_and_encryption_context() -> None:
    client = FakeAwsKmsClient()
    provider = AwsKmsProvider(client, key_arn=KEY_ARN)

    resolved, wrapped = provider.wrap_data_key(KEY_ARN, client.dek)
    unwrapped = provider.unwrap_data_key(resolved, wrapped)

    assert resolved == KEY_ARN
    assert wrapped == client.ciphertext
    assert unwrapped == client.dek
    assert client.calls[0][1]["KeyId"] == KEY_ARN
    assert client.calls[0][1]["EncryptionContext"] == CONTEXT
    assert client.calls[1][1]["EncryptionContext"] == CONTEXT


def test_aws_kms_rejects_aliases_and_non_arn_identifiers() -> None:
    with pytest.raises(ValueError, match="full customer-managed key ARN"):
        AwsKmsProvider(FakeAwsKmsClient(), key_arn="alias/aegis-tpm")


def test_aws_kms_rejects_key_substitution_before_network_call() -> None:
    client = FakeAwsKmsClient()
    provider = AwsKmsProvider(client, key_arn=KEY_ARN)

    other_arn = (
        "arn:aws:kms:af-south-1:123456789012:key/"
        "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    )
    with pytest.raises(TpmKeyStoreError, match="does not match"):
        provider.wrap_data_key(other_arn, b"d" * 32)
    assert client.calls == []


def test_aws_kms_rejects_non_256_bit_data_keys() -> None:
    provider = AwsKmsProvider(FakeAwsKmsClient(), key_arn=KEY_ARN)

    with pytest.raises(ValueError, match="32-byte AES-256"):
        provider.wrap_data_key(KEY_ARN, b"short")


def test_aws_kms_maps_provider_failures_to_store_error() -> None:
    class DeniedClient:
        def encrypt(self, **kwargs):
            raise PermissionError("access denied")

        def decrypt(self, **kwargs):
            raise PermissionError("access denied")

    provider = AwsKmsProvider(DeniedClient(), key_arn=KEY_ARN)
    with pytest.raises(TpmKeyStoreError, match="failed to wrap"):
        provider.wrap_data_key(KEY_ARN, b"d" * 32)
    with pytest.raises(TpmKeyStoreError, match="failed to unwrap"):
        provider.unwrap_data_key(KEY_ARN, b"opaque")


def test_aws_kms_rejects_unexpected_key_arn_response() -> None:
    class SubstitutedClient(FakeAwsKmsClient):
        def encrypt(self, **kwargs):
            other_arn = (
                "arn:aws:kms:af-south-1:123456789012:key/"
                "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
            )
            return {"KeyId": other_arn, "CiphertextBlob": b"opaque"}

    provider = AwsKmsProvider(SubstitutedClient(), key_arn=KEY_ARN)
    with pytest.raises(TpmKeyStoreError, match="unexpected key ARN"):
        provider.wrap_data_key(KEY_ARN, b"d" * 32)
