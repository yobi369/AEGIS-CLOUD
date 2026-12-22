"""External key-provider boundary for TPM blob envelope encryption.

Concrete cloud KMS/secret-manager adapters are injected by deployment code.
This module never creates, persists, caches, logs, or falls back to key material.
"""
from __future__ import annotations

from typing import Protocol

from aegis_cloud.tpm2_key_store import TpmKeyBlobCipher, TpmKeyStoreError


class TpmBlobDataKeyProvider(Protocol):
    """Resolve a versioned 256-bit data-encryption key from an external provider."""

    def resolve_data_key(self, key_id: str) -> tuple[str, bytes]:
        """Return (resolved_key_id, 32-byte key material) for the exact key ID."""


class TpmBlobCipherResolver:
    """Create short-lived ciphers from an injected external key provider."""

    def __init__(self, provider: TpmBlobDataKeyProvider) -> None:
        if not callable(getattr(provider, "resolve_data_key", None)):
            raise TypeError("A compatible external TPM blob data-key provider is required")
        self._provider = provider

    def cipher_for(self, key_id: str) -> TpmKeyBlobCipher:
        """Resolve one immutable key version; never fall back or cache key bytes."""
        if not isinstance(key_id, str) or not key_id.strip() or len(key_id) > 128:
            raise ValueError("A valid external TPM blob encryption key ID is required")
        try:
            resolved_id, key_material = self._provider.resolve_data_key(key_id)
        except Exception as exc:
            raise TpmKeyStoreError(
                f"External TPM blob encryption key is unavailable: {key_id}"
            ) from exc
        if resolved_id != key_id:
            raise TpmKeyStoreError("External provider returned a different key version")
        if not isinstance(key_material, bytes) or len(key_material) != 32:
            raise TpmKeyStoreError("External provider returned invalid AES-256 key material")
        return TpmKeyBlobCipher(key_material, key_id=resolved_id)
