from __future__ import annotations

from types import SimpleNamespace

import pytest

from aegis_cloud.tpm2_child_key import (
    Tpm2ChildKeyError,
    Tpm2P256ChildKeyProvisioner,
)


class FakeName:
    def __init__(self, value: bytes) -> None:
        self.value = value

    def marshal(self) -> bytes:
        return self.value


class FakePublic:
    def __init__(self, *, name: bytes = b"child-name", attributes: int = 262258):
        self._wire = b"child-public"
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
                        details=SimpleNamespace(ecdsa=SimpleNamespace(hashAlg=11)),
                    ),
                )
            ),
            unique=SimpleNamespace(
                ecc=SimpleNamespace(
                    x=SimpleNamespace(buffer=b"X" * 32),
                    y=SimpleNamespace(buffer=b"Y" * 32),
                )
            ),
        )

    def marshal(self) -> bytes:
        return self._wire

    def get_name(self) -> FakeName:
        return FakeName(self._name)


class FakeBlob:
    def __init__(self, value: bytes):
        self.value = value

    def marshal(self) -> bytes:
        return self.value


class FakeEsapi:
    def __init__(self, public: FakePublic, *, read_name: bytes | None = None):
        self.public = public
        self.read_name = read_name or public.get_name().marshal()
        self.flushed: list[str] = []
        self.created = False

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def create_primary(self, *_args):
        return "parent-handle", self.public, None, None, None

    def create(self, *_args):
        self.created = True
        return FakeBlob(b"wrapped-private"), self.public, None, None, None

    def load(self, *_args):
        return "child-handle"

    def read_public(self, handle):
        return (
            self.public,
            FakeName(self.read_name),
            FakeName(b"qualified-child-name"),
        )

    def flush_context(self, handle):
        self.flushed.append(handle)


def make_provisioner(instance: FakeEsapi):
    return Tpm2P256ChildKeyProvisioner(
        "swtpm:host=127.0.0.1,port=2321",
        esapi_factory=lambda **_kwargs: instance,
        template_factory=lambda *_args, **_kwargs: object(),
        sensitive_create_factory=lambda: object(),
        data_factory=lambda: object(),
        pcr_selection_factory=lambda: object(),
        private_blob_parser=lambda value: value,
        public_blob_parser=lambda value: value,
        owner_hierarchy="OWNER",
        required_attributes=262258,
        storage_parent_attributes=196722,
        ecc_algorithm=0x23,
        sha256_algorithm=11,
        curve_id=3,
        ecdsa_scheme=0x18,
    )


def test_creates_reloads_and_validates_wrapped_child_key():
    public = FakePublic()
    instance = FakeEsapi(public)

    report = make_provisioner(instance).create_and_reload()

    assert report.private_blob == b"wrapped-private"
    assert report.public_blob == b"child-public"
    assert report.name == b"child-name"
    assert report.qualified_name == b"qualified-child-name"
    assert report.public_key_x == b"X" * 32
    assert report.public_key_y == b"Y" * 32
    assert report.provider_usable is False
    assert instance.created is True
    assert instance.flushed == ["child-handle", "parent-handle"]


def test_rejects_reloaded_name_mismatch_and_flushes_both_handles():
    public = FakePublic()
    instance = FakeEsapi(public, read_name=b"wrong-name")

    with pytest.raises(Tpm2ChildKeyError, match="Name"):
        make_provisioner(instance).create_and_reload()

    assert instance.flushed == ["child-handle", "parent-handle"]


def test_rejects_child_missing_required_attributes():
    instance = FakeEsapi(FakePublic(attributes=1))

    with pytest.raises(Tpm2ChildKeyError, match="attributes"):
        make_provisioner(instance).create_and_reload()

    assert instance.flushed == ["child-handle", "parent-handle"]


@pytest.mark.parametrize("tcti", ["", " ", None, "device:/dev/tpm0\x00bad"])
def test_requires_explicit_valid_tcti(tcti):
    with pytest.raises(ValueError):
        Tpm2P256ChildKeyProvisioner(tcti)
