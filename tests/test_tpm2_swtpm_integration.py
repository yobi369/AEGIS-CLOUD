from __future__ import annotations

import os

import pytest

from aegis_cloud.tpm2_transport import Tpm2PytssTransport


def test_explicit_swtpm_tcti_completes_real_esapi_capability_and_property_probes():
    tcti = os.environ.get("AEGIS_TPM2_TEST_TCTI")
    if not tcti:
        pytest.skip("AEGIS_TPM2_TEST_TCTI is not configured")

    transport = Tpm2PytssTransport(tcti)
    algorithms = transport.probe_algorithm_capability()
    properties = transport.probe_fixed_properties()

    assert algorithms.command == "TPM2_GetCapability(ALGS)"
    assert algorithms.response_received is True
    assert algorithms.provider_usable is False
    assert properties.response_received is True
    assert properties.provider_usable is False
    assert properties.properties
    assert properties.family_indicator is not None
