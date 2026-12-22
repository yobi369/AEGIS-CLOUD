"""Fail-closed discovery of local TPM 2.0 prerequisites.

Discovery is advisory only: it never claims that a TPM is provisioned, that a
key is non-exportable, or that attestation evidence is valid.
"""

import shutil
import sys
from dataclasses import dataclass
from importlib.util import find_spec
from pathlib import Path


@dataclass(frozen=True)
class Tpm2CapabilityReport:
    """Local prerequisites observed without issuing TPM commands."""

    platform: str
    tpm_device_present: bool
    tpm2_pytss_available: bool
    tpm2_tools_available: bool
    provider_usable: bool
    reasons: tuple[str, ...]


def detect_tpm2_capabilities(
    *,
    platform: str | None = None,
    device_paths: tuple[str, ...] = ("/dev/tpmrm0", "/dev/tpm0"),
    module_available: bool | None = None,
    tools_available: bool | None = None,
) -> Tpm2CapabilityReport:
    """Report prerequisites; never opens a device or enables attestation.

    Overrides exist for deterministic unit tests. A positive result means only
    that expected local interfaces appear present, not that TPM operations work.
    """
    current_platform = platform or sys.platform
    if current_platform.startswith("linux"):
        device_present = any(Path(path).exists() for path in device_paths)
    else:
        # Windows TBS and macOS device access require platform-specific adapters.
        # Until those adapters exist, report no supported device interface.
        device_present = False

    if module_available is None:
        try:
            module_available = find_spec("tpm2_pytss") is not None
        except (ImportError, ValueError):
            module_available = False
    if tools_available is None:
        tools_available = shutil.which("tpm2_getcap") is not None

    reasons: list[str] = []
    if not current_platform.startswith("linux"):
        reasons.append("platform_adapter_unimplemented")
    if not device_present:
        reasons.append("tpm_device_interface_not_detected")
    if not module_available:
        reasons.append("tpm2_pytss_unavailable")
    if not tools_available:
        reasons.append("tpm2_tools_unavailable")

    # This milestone is discovery only. Do not turn prerequisite detection into
    # an attestation provider or a hardware-assurance signal.
    return Tpm2CapabilityReport(
        platform=current_platform,
        tpm_device_present=device_present,
        tpm2_pytss_available=bool(module_available),
        tpm2_tools_available=bool(tools_available),
        provider_usable=False,
        reasons=tuple(reasons or ["provider_implementation_pending"]),
    )
