"""Native KMS envelope encryption for persisted TPM-wrapped blobs.

A fresh AES-256 data-encryption key (DEK) is generated per blob. The external
provider wraps that DEK; only the wrapped DEK and AES-GCM ciphertext are stored.
"""
from __future__ import annotations

import os
from typing import Protocol
from uuid import UUID

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from aegis_cloud.tpm2_key_store import EncryptedBlob, TpmKeyStoreError


class TpmBlobKmsProvider(Protocol):
    """Minimal KMS contract using a stable immutable KEK version identifier."""

    def wrap_data_key(self, key_id: str, plaintext_data_key: bytes) -> tuple[str, bytes]:
        """Return the exact KEK version ID and opaque wrapped DEK."""

    def unwrap_data_key(self, key_id: str, wrapped_data_key: bytes) -> bytes:
        """Unwrap a DEK using the exact KEK version ID."""


class TpmKmsEnvelopeCipher:
    """Per-blob DEK envelope; no plaintext DEK is persisted or cached."""

    def __init__(self, provider: TpmBlobKmsProvider, *, key_id: str) -> None:
        if not isinstance(key_id, str) or not key_id.strip() or len(key_id) > 128:
            raise ValueError("An immutable KMS key-version identifier is required")
        if not callable(getattr(provider, "wrap_data_key", None)) or not callable(
            getattr(provider, "unwrap_data_key", None)
        ):
            raise TypeError("KMS provider must implement wrap_data_key and unwrap_data_key")
        self._provider = provider
        self.key_id = key_id

    @staticmethod
    def _aad(organization_id: UUID, agent_id: UUID, key_id: UUID, version: int) -> bytes:
        context = (
            f"aegis-tpm-child-key:v1:{organization_id}:"
            f"{agent_id}:{key_id}:{version}"
        )
        return context.encode("ascii")

    def encrypt(
        self, plaintext: bytes, *, organization_id: UUID, agent_id: UUID,
        key_id: UUID, version: int,
    ) -> EncryptedBlob:
        if not isinstance(plaintext, bytes) or not plaintext:
            raise ValueError("TPM-wrapped private blob must be non-empty bytes")
        dek = os.urandom(32)
        try:
            resolved_id, wrapped = self._provider.wrap_data_key(self.key_id, dek)
        except Exception as exc:
            raise TpmKeyStoreError("KMS failed to wrap TPM blob data key") from exc
        if resolved_id != self.key_id or not isinstance(wrapped, bytes) or not wrapped:
            raise TpmKeyStoreError("KMS returned an invalid key version or wrapped data key")
        nonce = os.urandom(12)
        ciphertext = AESGCM(dek).encrypt(
            nonce, plaintext, self._aad(organization_id, agent_id, key_id, version)
        )
        return EncryptedBlob(nonce, ciphertext, resolved_id, wrapped)

    def decrypt(
        self, blob: EncryptedBlob, *, organization_id: UUID, agent_id: UUID,
        key_id: UUID, version: int,
    ) -> bytes:
        if blob.key_id != self.key_id:
            raise TpmKeyStoreError("Stored blob requires a different KMS key version")
        if not isinstance(blob.wrapped_data_key, bytes) or not blob.wrapped_data_key:
            raise TpmKeyStoreError("Stored TPM blob has no KMS-wrapped data key")
        try:
            dek = self._provider.unwrap_data_key(self.key_id, blob.wrapped_data_key)
            if not isinstance(dek, bytes) or len(dek) != 32:
                raise TpmKeyStoreError("KMS returned invalid AES-256 data key material")
            return AESGCM(dek).decrypt(
                blob.nonce, blob.ciphertext,
                self._aad(organization_id, agent_id, key_id, version),
            )
        except TpmKeyStoreError:
            raise
        except Exception as exc:
            raise TpmKeyStoreError("KMS unwrap or TPM blob authentication failed") from exc
