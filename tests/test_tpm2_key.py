from __future__ import annotations

from types import SimpleNamespace

import pytest

from aegis_cloud.tpm2_key import (
    Tpm2KeyProvisioningError,
    Tpm2P256PrimaryKeyProvisioner,
)


class FakeName:
    def __init__(self, value: bytes) -> None:
        self.value = value

    def marshal(self) -> bytes:
        return self.value


class FakePublic:
    def __init__(self, *, attributes: int = 262258, name: bytes = b"\x00\x20" + b"N" * 32):
        self._wire = b"public-area"
        self._name = name
        self.publicArea = SimpleNamespace(
            type=0x23,
            nameAlg=11,
            objectAttributes=attributes,
            parameters=SimpleNamespace(
                eccDetail=SimpleNamespace(
                    curveID=3,
                    scheme=SimpleNamespace(
                        scheme=0x18,
                        details=SimpleNamespace(
                            ecdsa=SimpleNamespace(hashAlg=11)
                        ),
                    ),
                )
            ),
            unique=SimpleNamespace(
                ecc=SimpleNamespace(\n                    x=SimpleNamespace(buffer=b"X" * 32),\n                    y=SimpleNamespace(buffer=b"Y" * 32),\n                )
            ),
        )

    def marshal(self) -> bytes:
        return self._wire

    def get_name(self) -> FakeName:
        return FakeName(self._name)


class FakeEsapi:
    def __init__(self, *, tcti: str, public: FakePublic, name: bytes | None = None):
        self.tcti = tcti
        self.public = public
        self.name = name if name is not None else public.get_name().marshal()
        self.flushed = []

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def create_primary(self, *_args):
        return "transient-handle", self.public, None, None, None

    def read_public(self, _handle):
        return self.public, FakeName(self.name), FakeName(b"qualified-name")

    def flush_context(self, handle):
        self.flushed.append(handle)


def make_provisioner(instance: FakeEsapi, *, attributes: int = 262258):
    return Tpm2P256PrimaryKeyProvisioner(
        "swtpm:host=127.0.0.1,port=2321",
        esapi_factory=lambda **_kwargs: instance,
        template_factory=lambda *_args, **_kwargs: object(),
        owner_hierarchy="OWNER",
        required_attributes=attributes,
        curve_id=3,
        ecc_algorithm=0x23,
        sha256_algorithm=11,
        ecdsa_scheme=0x18,
    )


def test_provisions_and_validates_p256_primary_and_flushes_handle():
    public = FakePublic()
    instance = FakeEsapi(tcti="swtpm:host=127.0.0.1,port=2321", public=public)

    report = make_provisioner(instance).create_and_validate()

    assert report.public_area == b"public-area"
    assert report.name == public.get_name().marshal()
    assert report.qualified_name == b"qualified-name"
    assert report.public_key_x == b"X" * 32
    assert report.public_key_y == b"Y" * 32
    assert report.provider_usable is False
    assert instance.flushed == ["transient-handle"]


def test_rejects_tpm_name_mismatch_and_still_flushes_handle():
    public = FakePublic()
    instance = FakeEsapi(
        tcti="swtpm:host=127.0.0.1,port=2321",
        public=public,
        name=b"wrong-name",
    )

    with pytest.raises(Tpm2KeyProvisioningError, match="Name"):
        make_provisioner(instance).create_and_validate()

    assert instance.flushed == ["transient-handle"]


def test_rejects_missing_fixed_key_attributes_and_flushes_handle():
    public = FakePublic(attributes=1)
    instance = FakeEsapi(tcti="swtpm:host=127.0.0.1,port=2321", public=public)

    with pytest.raises(Tpm2KeyProvisioningError, match="attributes"):
        make_provisioner(instance).create_and_validate()

    assert instance.flushed == ["transient-handle"]


@pytest.mark.parametrize("tcti", ["", " ", None, "device:/dev/tpm0\x00bad"])
def test_requires_explicit_valid_tcti(tcti):
    with pytest.raises(ValueError):
        Tpm2P256PrimaryKeyProvisioner(tcti)
