from __future__ import annotations

from types import SimpleNamespace

import pytest

from aegis_cloud.tpm2_transport import (
    Tpm2PytssTransport,
    Tpm2TransportError,
)


class FakeEsapi:
    def __init__(self, *, tcti: str, response=None) -> None:
        self.tcti = tcti
        self.closed = False
        self.query = None
        self.response = response or (False, object())

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.closed = True

    def get_capability(self, capability, prop, *, property_count):
        self.query = (capability, prop, property_count)
        return self.response


def test_transport_uses_explicit_tcti_and_only_reads_bounded_algorithm_capability():
    instances = []

    def factory(*, tcti):
        instance = FakeEsapi(tcti=tcti)
        instances.append(instance)
        return instance

    transport = Tpm2PytssTransport(
        "device:/dev/tpmrm0",
        esapi_factory=factory,
        algorithm_capability="ALGS",
    )

    result = transport.probe_algorithm_capability()

    assert result.command == "TPM2_GetCapability(ALGS)"
    assert result.response_received is True
    assert result.more_data is False
    assert result.provider_usable is False
    assert instances[0].tcti == "device:/dev/tpmrm0"
    assert instances[0].query == ("ALGS", 0, 64)
    assert instances[0].closed is True


@pytest.mark.parametrize("tcti", ["", "   ", None, "device:/dev/tpm0\x00bad"])
def test_transport_requires_valid_explicit_tcti(tcti):
    with pytest.raises(ValueError):
        Tpm2PytssTransport(tcti, esapi_factory=lambda **_kwargs: None, algorithm_capability=0)


def test_transport_fails_closed_when_esapi_query_fails():
    class BrokenEsapi(FakeEsapi):
        def get_capability(self, *_args, **_kwargs):
            raise OSError("device unavailable")

    transport = Tpm2PytssTransport(
        "device:/dev/tpmrm0",
        esapi_factory=BrokenEsapi,
        algorithm_capability="ALGS",
    )

    with pytest.raises(Tpm2TransportError, match="query failed"):
        transport.probe_algorithm_capability()


def test_fixed_property_probe_parses_untrusted_diagnostics_and_closes_esapi():
    items = [
        SimpleNamespace(property=0x100, value=int.from_bytes(b"2.0\x00", "big")),
        SimpleNamespace(property=0x105, value=int.from_bytes(b"IFX\x00", "big")),
        SimpleNamespace(property=0x10B, value=0x00010002),
        SimpleNamespace(property=0x10C, value=0x00030004),
    ]
    tagged = SimpleNamespace(count=len(items), tpmProperty=items)
    data = SimpleNamespace(data=SimpleNamespace(tpmProperties=tagged))
    instances = []

    def factory(*, tcti):
        instance = FakeEsapi(tcti=tcti, response=(False, data))
        instances.append(instance)
        return instance

    transport = Tpm2PytssTransport(
        "swtpm:host=127.0.0.1,port=2321",
        esapi_factory=factory,
        property_capability="TPM_PROPERTIES",
    )

    report = transport.probe_fixed_properties()

    assert report.manufacturer == "IFX"
    assert report.family_indicator == "2.0"
    assert report.firmware_version_1 == 0x00010002
    assert report.firmware_version_2 == 0x00030004
    assert report.provider_usable is False
    assert report.properties == tuple((item.property, item.value) for item in items)
    assert instances[0].query == ("TPM_PROPERTIES", 0x100, 64)
    assert instances[0].closed is True


def test_fixed_property_probe_rejects_truncated_response():
    transport = Tpm2PytssTransport(
        "swtpm:host=127.0.0.1,port=2321",
        esapi_factory=lambda **_kwargs: FakeEsapi(
            tcti="swtpm:host=127.0.0.1,port=2321",
            response=(True, object()),
        ),
        property_capability="TPM_PROPERTIES",
    )

    with pytest.raises(Tpm2TransportError, match="exceeded"):
        transport.probe_fixed_properties()


def test_fixed_property_probe_fails_closed_on_malformed_response():
    transport = Tpm2PytssTransport(
        "swtpm:host=127.0.0.1,port=2321",
        esapi_factory=lambda **_kwargs: FakeEsapi(
            tcti="swtpm:host=127.0.0.1,port=2321",
            response=(False, object()),
        ),
        property_capability="TPM_PROPERTIES",
    )

    with pytest.raises(Tpm2TransportError, match="query failed"):
        transport.probe_fixed_properties()
