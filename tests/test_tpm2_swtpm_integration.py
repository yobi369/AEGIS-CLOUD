from __future__ import annotations

import os

import pytest

from aegis_cloud.tpm2_transport import Tpm2PytssTransport


def test_explicit_swtpm_tcti_completes_real_esapi_capability_probe():
    tcti = os.environ.get("AEGIS_TPM2_TEST_TCTI")
    if not tcti:
        pytest.skip("AEGIS_TPM2_TEST_TCTI is not configured")

    result = Tpm2PytssTransport(tcti).probe_algorithm_capability()

    assert result.command == "TPM2_GetCapability(ALGS)"
    assert result.response_received is True
    assert result.provider_usable is False
