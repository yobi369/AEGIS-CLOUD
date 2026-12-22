from __future__ import annotations

import pytest

from aegis_cloud.tpm2_key_store import TpmKeyStoreError
from aegis_cloud.tpm2_kms import TpmBlobCipherResolver


class FakeProvider:
    def __init__(self, key_id: str = "kms-v1", key: bytes = b"k" * 32) -> None:
        self.key_id = key_id
        self.key = key
        self.requested: list[str] = []

    def resolve_data_key(self, key_id: str) -> tuple[str, bytes]:
        self.requested.append(key_id)
        return self.key_id, self.key


def test_resolves_exact_immutable_key_version_without_caching() -> None:
    provider = FakeProvider()
    resolver = TpmBlobCipherResolver(provider)

    first = resolver.cipher_for("kms-v1")
    second = resolver.cipher_for("kms-v1")

    assert first.key_id == "kms-v1"
    assert second.key_id == "kms-v1"
    assert first is not second
    assert provider.requested == ["kms-v1", "kms-v1"]


def test_rejects_provider_key_version_substitution() -> None:
    resolver = TpmBlobCipherResolver(FakeProvider(key_id="kms-v2"))

    with pytest.raises(TpmKeyStoreError, match="different key version"):
        resolver.cipher_for("kms-v1")


@pytest.mark.parametrize("key", [b"", b"x" * 31, b"x" * 33, "not-bytes"])
def test_rejects_invalid_key_material(key: object) -> None:
    provider = FakeProvider()
    provider.key = key  # type: ignore[assignment]
    resolver = TpmBlobCipherResolver(provider)

    with pytest.raises(TpmKeyStoreError, match="invalid AES-256"):
        resolver.cipher_for("kms-v1")


def test_provider_failure_fails_closed() -> None:
    class UnavailableProvider:
        def resolve_data_key(self, key_id: str) -> tuple[str, bytes]:
            raise RuntimeError("provider unavailable")

    resolver = TpmBlobCipherResolver(UnavailableProvider())

    with pytest.raises(TpmKeyStoreError, match="unavailable"):
        resolver.cipher_for("kms-v1")


def test_rejects_invalid_key_identifier_before_provider_call() -> None:
    provider = FakeProvider()
    resolver = TpmBlobCipherResolver(provider)

    with pytest.raises(ValueError):
        resolver.cipher_for(" ")

    assert provider.requested == []
