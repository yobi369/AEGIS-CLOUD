from __future__ import annotations

from uuid import uuid4

import pytest
from cryptography.exceptions import InvalidTag

from aegis_cloud.tpm2_key_store import (
    EncryptedBlob,
    TpmKeyBlobCipher,
    TpmKeyStoreError,
)


def test_encrypts_and_decrypts_wrapped_blob_with_context_binding():
    cipher = TpmKeyBlobCipher(b"K" * 32, key_id="kms-key-v3")
    org, agent, key = uuid4(), uuid4(), uuid4()
    encrypted = cipher.encrypt(
        b"opaque-tpm-private-blob",
        organization_id=org, agent_id=agent, key_id=key, version=1,
    )

    assert encrypted.ciphertext != b"opaque-tpm-private-blob"
    assert cipher.decrypt(
        encrypted, organization_id=org, agent_id=agent, key_id=key, version=1,
    ) == b"opaque-tpm-private-blob"


def test_ciphertext_cannot_be_moved_to_another_agent_or_key_version():
    cipher = TpmKeyBlobCipher(b"K" * 32, key_id="kms-key-v3")
    org, agent, key = uuid4(), uuid4(), uuid4()
    encrypted = cipher.encrypt(
        b"opaque-tpm-private-blob",
        organization_id=org, agent_id=agent, key_id=key, version=1,
    )

    with pytest.raises(TpmKeyStoreError, match="integrity"):
        cipher.decrypt(
            encrypted, organization_id=org, agent_id=uuid4(), key_id=key, version=1,
        )
    with pytest.raises(TpmKeyStoreError, match="integrity"):
        cipher.decrypt(
            encrypted, organization_id=org, agent_id=agent, key_id=key, version=2,
        )


def test_cipher_rejects_wrong_key_id_and_invalid_key_length():
    with pytest.raises(ValueError, match="32-byte"):
        TpmKeyBlobCipher(b"short", key_id="kms-key-v3")

    cipher = TpmKeyBlobCipher(b"K" * 32, key_id="kms-key-v3")
    with pytest.raises(TpmKeyStoreError, match="different external"):
        cipher.decrypt(
            EncryptedBlob(b"0" * 12, b"not-ciphertext", "old-key"),
            organization_id=uuid4(), agent_id=uuid4(), key_id=uuid4(), version=1,
        )
