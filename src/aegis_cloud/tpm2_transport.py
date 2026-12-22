"""Explicit-TCTI TPM 2.0 transport boundary using tpm2-pytss ESAPI.

This module performs a read-only algorithm-capability query. It does not create
keys, read PCRs, produce attestation evidence, or enable an attestation profile.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any


class Tpm2TransportError(RuntimeError):
    """Raised when the TPM transport cannot complete its read-only probe."""


class Tpm2PytssUnavailable(Tpm2TransportError):
    """Raised when the optional tpm2-pytss/native TSS stack is unavailable."""


@dataclass(frozen=True)
class Tpm2TransportProbe:
    """Outcome of one TPM2_GetCapability(ALGS) command."""

    command: str
    response_received: bool
    more_data: bool
    provider_usable: bool = False


class Tpm2PytssTransport:
    """Open ESAPI through an explicit TCTI and issue one read-only query.

    An explicit TCTI is mandatory. Passing None to ESAPI would allow its
    implicit default selection, which can silently choose a different transport
    (including a local simulator). This adapter never selects or retries a TCTI.
    """

    _MAX_ALGORITHM_PROPERTIES = 64

    def __init__(
        self,
        tcti: str,
        *,
        esapi_factory: Callable[..., Any] | None = None,
        algorithm_capability: Any | None = None,
    ) -> None:
        if not isinstance(tcti, str) or not tcti.strip():
            raise ValueError("An explicit non-empty TCTI configuration is required")
        if len(tcti) > 512 or "\x00" in tcti:
            raise ValueError("TCTI configuration is invalid")
        self._tcti = tcti
        self._esapi_factory = esapi_factory
        self._algorithm_capability = algorithm_capability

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

    def probe_algorithm_capability(self) -> Tpm2TransportProbe:
        """Issue TPM2_GetCapability for at most 64 algorithm properties."""
        esapi_factory, algorithm_capability = self._load_api()
        try:
            with esapi_factory(tcti=self._tcti) as esys:
                more_data, _capability_data = esys.get_capability(
                    algorithm_capability,
                    0,
                    property_count=self._MAX_ALGORITHM_PROPERTIES,
                )
        except Exception as exc:
            raise Tpm2TransportError("TPM algorithm-capability query failed") from exc

        return Tpm2TransportProbe(
            command="TPM2_GetCapability(ALGS)",
            response_received=True,
            more_data=bool(more_data),
        )
