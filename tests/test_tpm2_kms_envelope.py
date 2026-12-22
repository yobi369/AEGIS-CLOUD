from __future__ import annotations

from uuid import uuid4

import pytest

from aegis_cloud.tpm2_key_store import EncryptedBlob, TpmKeyStoreError
from aegis_cloud.tpm2_kms_envelope import TpmKmsEnvelopeCipher


class FakeKms:
    def __init__(self) -> None:
        self.keys: dict[bytes, bytes] = {}

    def wrap_data_key(self, key_id: str, plaintext_data_key: bytes) -> tuple[str, bytes]:
        wrapped = b"wrapped:" + plaintext_data_key
        self.keys[wrapped] = plaintext_data_key
        return key_id, wrapped

    def unwrap_data_key(self, key_id: str, wrapped_data_key: bytes) -> bytes:
        return self.keys[wrapped_data_key]


def test_kms_envelope_round_trip_and_persists_only_wrapped_dek() -> None:
    kms = FakeKms()
    cipher = TpmKmsEnvelopeCipher(kms, key_id="kms-key-version-7")
    org, agent, record = uuid4(), uuid4(), uuid4()
    encrypted = cipher.encrypt(
        b"opaque-tpm-private-blob", organization_id=org, agent_id=agent,
        key_id=record, version=3,
    )

    assert encrypted.wrapped_data_key is not None
    assert b"opaque-tpm-private-blob" not in encrypted.ciphertext
    assert cipher.decrypt(
        encrypted, organization_id=org, agent_id=agent, key_id=record, version=3,
    ) == b"opaque-tpm-private-blob"


def test_kms_envelope_binds_ciphertext_to_tenant_agent_and_version() -> None:
    kms = FakeKms()
    cipher = TpmKmsEnvelopeCipher(kms, key_id="kms-key-version-7")
    org, agent, record = uuid4(), uuid4(), uuid4()
    encrypted = cipher.encrypt(
        b"opaque", organization_id=org, agent_id=agent, key_id=record, version=3,
    )

    with pytest.raises(TpmKeyStoreError, match="unwrap or TPM blob authentication"):
        cipher.decrypt(
            encrypted, organization_id=org, agent_id=uuid4(), key_id=record, version=3,
        )


def test_kms_envelope_rejects_legacy_record_without_wrapped_dek() -> None:
    cipher = TpmKmsEnvelopeCipher(FakeKms(), key_id="kms-key-version-7")
    legacy = EncryptedBlob(b"n" * 12, b"ciphertext", "kms-key-version-7", None)

    with pytest.raises(TpmKeyStoreError, match="no KMS-wrapped data key"):
        cipher.decrypt(
            legacy, organization_id=uuid4(), agent_id=uuid4(), key_id=uuid4(), version=1,
        )


def test_kms_key_version_substitution_fails_closed() -> None:
    cipher = TpmKmsEnvelopeCipher(FakeKms(), key_id="kms-key-version-7")
    blob = EncryptedBlob(b"n" * 12, b"ciphertext", "kms-key-version-6", b"wrapped")

    with pytest.raises(TpmKeyStoreError, match="different KMS key identifier"):
        cipher.decrypt(
            blob, organization_id=uuid4(), agent_id=uuid4(), key_id=uuid4(), version=1,
        )
