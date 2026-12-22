from aegis_cloud.tpm2_capabilities import detect_tpm2_capabilities


def test_tpm2_discovery_reports_missing_prerequisites(monkeypatch):
    report = detect_tpm2_capabilities(
        platform="linux",
        device_paths=("/definitely/not/a/tpm/device",),
        module_available=False,
        tools_available=False,
    )

    assert report.platform == "linux"
    assert not report.tpm_device_present
    assert not report.tpm2_pytss_available
    assert not report.tpm2_tools_available
    assert not report.provider_usable
    assert set(report.reasons) == {
        "tpm_device_interface_not_detected",
        "tpm2_pytss_unavailable",
        "tpm2_tools_unavailable",
    }


def test_tpm2_discovery_never_enables_provider_from_prerequisites():
    report = detect_tpm2_capabilities(
        platform="linux",
        device_paths=(),
        module_available=True,
        tools_available=True,
    )

    assert report.tpm2_pytss_available
    assert report.tpm2_tools_available
    assert report.provider_usable is False
    assert report.reasons == ("tpm_device_interface_not_detected",)


def test_non_linux_platform_fails_closed():
    report = detect_tpm2_capabilities(
        platform="win32",
        module_available=True,
        tools_available=True,
    )

    assert not report.tpm_device_present
    assert not report.provider_usable
    assert "platform_adapter_unimplemented" in report.reasons
