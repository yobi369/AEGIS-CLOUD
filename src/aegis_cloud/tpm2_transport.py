""""Explicit-TCTI TPM 2.0 transport boundary using tpm2-pytss ESAPI.

This module performs bounded, read-only capability/property queries. It does
not create keys, read PCRs, produce attestation evidence, or enable a profile.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any


class Tpm2TransportError(RuntimeError):
    """Raised when the TPM transport cannot complete a read-only query."""


class Tpm2PytssUnavailable(Tpm2TransportError):
    """Raised when the optional tpm2-pytss/native TSS stack is unavailable."""


@dataclass(frozen=True)
class Tpm2TransportProbe:
    """Outcome of one TPM2_GetCapability(ALGS) command."""

    command: str
    response_received: bool
    more_data: bool
    provider_usable: bool = False


@dataclass(frozen=True)
class Tpm2PropertyReport:
    """Untrusted values reported by TPM2_CAP_TPM_PROPERTIES."""

    properties: tuple[tuple[int, int], ...]
    manufacturer: str | None
    family_indicator: str | None
    firmware_version_1: int | None
    firmware_version_2: int | None
    response_received: bool = True
    provider_usable: bool = False


class Tpm2PytssTransport:
    """Open ESAPI through an explicit TCTI and issue bounded read-only queries.

    An explicit TCTI is mandatory. Passing None to ESAPI would allow its
    implicit default selection, which can silently choose a different transport.
    This adapter never selects or retries a TCTI.
    """

    _MAX_CAPABILITY_PROPERTIES = 64
    _TPM2_PT_FAMILY_INDICATOR = 0x100
    _TPM2_PT_MANUFACTURER = 0x105
    _TPM2_PT_FIRMWARE_VERSION_1 = 0x10B
    _TPM2_PT_FIRMWARE_VERSION_2 = 0x10C

    def __init__(
        self,
        tcti: str,
        *,
        esapi_factory: Callable[..., Any] | None = None,
        algorithm_capability: Any | None = None,
        property_capability: Any | None = None,
    ) -> None:
        if not isinstance(tcti, str) or not tcti.strip():
            raise ValueError("An explicit non-empty TCTI configuration is required")
        if len(tcti) > 512 or "\\x00" in tcti:
            raise ValueError("TCTI configuration is invalid")
        self._tcti = tcti
        self._esapi_factory = esapi_factory
        self._algorithm_capability = algorithm_capability
        self._property_capability = property_capability

    def _load_api(self) -> tuple[Callable[..., Any], Any]:
        if self._esapi_factory is not None and self._algorithm_capability is not None:
            return self._esapi_factory, self._algorithm_capability
        try:
            from tpm2_pytss import ESAPI, TPM2_CAP
        except (ImportError, OSError) as exc:
            raise Tpm2PytssUnavailable(
                "tpm2-pytss and its native TSS libraries are required"
            ) from exc
        return ESAPI, TPM2_CAP.ALGS

    def _load_property_api(self) -> tuple[Callable[..., Any], Any]:
        if self._esapi_factory is not None and self._property_capability is not None:
            return self._esapi_factory, self._property_capability
        try:
            from tpm2_pytss import ESAPI, TPM2_CAP
        except (ImportError, OSError) as exc:
            raise Tpm2PytssUnavailable(
                "tpm2-pytss and its native TSS libraries are required"
            ) from exc
        return ESAPI, TPM2_CAP.TPM_PROPERTIES

    @staticmethod
    def _decode_tpm_text(value: int) -> str:
        return value.to_bytes(4, byteorder="big", signed=False).decode(
            "ascii", errors="replace"
        ).rstrip("\\x00 ")

    def probe_algorithm_capability(self) -> Tpm2TransportProbe:
        """Issue TPM2_GetCapability for at most 64 algorithm properties."""
        esapi_factory, algorithm_capability = self._load_api()
        try:
            with esapi_factory(tcti=self._tcti) as esys:
                more_data, _capability_data = esys.get_capability(
                    algorithm_capability,
                    0,
                    property_count=self._MAX_CAPABILITY_PROPERTIES,
                )
        except Exception as exc:
            raise Tpm2TransportError("TPM algorithm-capability query failed") from exc

        return Tpm2TransportProbe(
            command="TPM2_GetCapability(ALGS)",
            response_received=True,
            more_data=bool(more_data),
        )

    def probe_fixed_properties(self) -> Tpm2PropertyReport:
        """Read a bounded set of fixed TPM properties as untrusted diagnostics."""
        esapi_factory, property_capability = self._load_property_api()
        try:
            with esapi_factory(tcti=self._tcti) as esys:
                more_data, capability_data = esys.get_capability(
                    property_capability,
                    self._TPM2_PT_FAMILY_INDICATOR,
                    property_count=self._MAX_CAPABILITY_PROPERTIES,
                )
                if more_data:
                    raise Tpm2TransportError(
                        "TPM fixed-property response exceeded the bounded query"
                    )
                tagged_properties = capability_data.tpmProperties.tpmProperty
                count = int(tagged_properties.count)
                if count < 0 or count > self._MAX_CAPABILITY_PROPERTIES:
                    raise Tpm2TransportError("TPM returned an invalid property count")
                properties = tuple(
                    (int(item.property), int(item.value))
                    for item in tagged_properties.tpmProperty[:count]
                )
        except Tpm2TransportError:
            raise
        except Exception as exc:
            raise Tpm2TransportError("TPM fixed-property query failed") from exc

        values = dict(properties)
        manufacturer_value = values.get(self._TPM2_PT_MANUFACTURER)
        family_value = values.get(self._TPM2_PT_FAMILY_INDICATOR)
        return Tpm2PropertyReport(
            properties=properties,
            manufacturer=(
                self._decode_tpm_text(manufacturer_value)
                if manufacturer_value is not None
                else None
            ),
            family_indicator=(
                self._decode_tpm_text(family_value)
                if family_value is not None
                else None
            ),
            firmware_version_1=values.get(self._TPM2_PT_FIRMWARE_VERSION_1),
            firmware_version_2=values.get(self._TPM2_PT_FIRMWARE_VERSION_2),
        )
