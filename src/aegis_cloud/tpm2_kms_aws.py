"""AWS KMS adapter for AEGIS TPM-blob DEK envelope encryption.

Uses a customer-managed symmetric KMS key identified by its full key ARN.
Credentials are obtained through boto3's default credential chain; callers
must not pass long-lived access keys or secrets to this adapter.
"""
from __future__ import annotations

import re
from typing import Any

from aegis_cloud.tpm2_key_store import TpmKeyStoreError

_KEY_ARN = re.compile(
    r"^arn:[a-z0-9-]+:kms:[a-z0-9-]+:\d{12}:key/(?:mrk-)?[0-9a-fA-F-]{36}$"
)
_ENCRYPTION_CONTEXT = {
    "aegis-purpose": "tpm-blob-data-encryption-key",
    "aegis-envelope-format": "v1",
}


class AwsKmsProvider:
    """Wrap and unwrap 256-bit DEKs with one pinned AWS KMS key ARN.

    The ARN identifies a stable KMS key resource, not an individual backing
    key-material version. AWS KMS automatic rotation retains the ability to
    decrypt ciphertext created under prior backing-key material.
    """

    def __init__(self, client: Any, *, key_arn: str) -> None:
        if not isinstance(key_arn, str) or not _KEY_ARN.fullmatch(key_arn):
            raise ValueError(
                "AWS KMS requires a full customer-managed key ARN; aliases are forbidden"
            )
        if not callable(getattr(client, "encrypt", None)) or not callable(
            getattr(client, "decrypt", None)
        ):
            raise TypeError("AWS KMS client must implement encrypt and decrypt")
        self._client = client
        self.key_arn = key_arn

    @classmethod
    def from_default_credentials(cls, *, key_arn: str, region_name: str) -> AwsKmsProvider:
        """Build a bounded-retry KMS client using the AWS default credential chain.

        The chain supports workload identity mechanisms such as web identity,
        ECS task roles, and EC2 instance roles. No static credentials are read
        from AEGIS-specific environment variables or accepted as arguments.
        """
        try:
            import boto3
            from botocore.config import Config
        except ImportError as exc:
            raise RuntimeError(
                "Install the optional AWS KMS dependency with 'pip install aegis-cloud[aws-kms]'"
            ) from exc
        if not isinstance(region_name, str) or not region_name.strip():
            raise ValueError("An explicit AWS region is required")
        config = Config(
            connect_timeout=2,
            read_timeout=5,
            retries={"mode": "standard", "max_attempts": 3},
        )
        client = boto3.client("kms", region_name=region_name, config=config)
        return cls(client, key_arn=key_arn)

    def _validate_key_id(self, key_id: str) -> None:
        if key_id != self.key_arn:
            raise TpmKeyStoreError("Requested KMS key ARN does not match the configured key")

    def wrap_data_key(self, key_id: str, plaintext_data_key: bytes) -> tuple[str, bytes]:
        """Encrypt a DEK with KMS; KMS ciphertext is opaque to the application."""
        self._validate_key_id(key_id)
        if not isinstance(plaintext_data_key, bytes) or len(plaintext_data_key) != 32:
            raise ValueError("AWS KMS adapter accepts only 32-byte AES-256 data keys")
        try:
            response = self._client.encrypt(
                KeyId=self.key_arn,
                Plaintext=plaintext_data_key,
                EncryptionContext=_ENCRYPTION_CONTEXT,
            )
            resolved_id = response.get("KeyId")
            ciphertext = response.get("CiphertextBlob")
            if resolved_id != self.key_arn or not isinstance(ciphertext, bytes) or not ciphertext:
                raise TpmKeyStoreError("AWS KMS returned an unexpected key ARN or empty ciphertext")
            return resolved_id, ciphertext
        except TpmKeyStoreError:
            raise
        except Exception as exc:
            raise TpmKeyStoreError("AWS KMS failed to wrap TPM blob data key") from exc

    def unwrap_data_key(self, key_id: str, wrapped_data_key: bytes) -> bytes:
        """Decrypt a KMS ciphertext blob using the same key ARN and context."""
        self._validate_key_id(key_id)
        if not isinstance(wrapped_data_key, bytes) or not wrapped_data_key:
            raise ValueError("A non-empty AWS KMS ciphertext blob is required")
        try:
            response = self._client.decrypt(
                KeyId=self.key_arn,
                CiphertextBlob=wrapped_data_key,
                EncryptionContext=_ENCRYPTION_CONTEXT,
            )
            resolved_id = response.get("KeyId")
            plaintext = response.get("Plaintext")
            valid_plaintext = isinstance(plaintext, bytes) and len(plaintext) == 32
            if resolved_id != self.key_arn or not valid_plaintext:
                raise TpmKeyStoreError(
                    "AWS KMS returned an unexpected key ARN or invalid AES-256 DEK"
                )
            return plaintext
        except TpmKeyStoreError:
            raise
        except Exception as exc:
            raise TpmKeyStoreError("AWS KMS failed to unwrap TPM blob data key") from exc
