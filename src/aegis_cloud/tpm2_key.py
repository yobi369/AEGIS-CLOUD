"""TPM-resident P-256 primary-key provisioning and public-area validation.

This module creates a transient primary signing key through an explicit TCTI,
checks its returned public area and TPM Name, then flushes the transient handle.
It does not persist a key, sign data, or enable an attestation profile.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any


class Tpm2KeyProvisioningError(RuntimeError):
    """Raised when TPM key creation or public-area validation fails."""


class Tpm2KeyApiUnavailable(Tpm2KeyProvisioningError):
    """Raised when tpm2-pytss or its native libraries are unavailable."""


@dataclass(frozen=True)
class Tpm2P256PrimaryKeyReport:
    """Validated public metadata for a TPM-created transient P-256 key."""

    public_area: bytes
    name: bytes
    qualified_name: bytes
    object_attributes: int
    curve_id: int
    name_algorithm: int
    signature_scheme: int
    public_key_x: bytes
    public_key_y: bytes
    provider_usable: bool = False


class Tpm2P256PrimaryKeyProvisioner:
    """Create and validate a TPM-resident P-256 signing primary.

    The caller must supply an explicit TCTI. The private portion is never
    returned by ESAPI and the transient handle is flushed before returning.
    A primary key is hierarchy-seed-derived; this is a provisioning milestone,
    not a durable per-agent child-key lifecycle.
    """

    def __init__(
        self,
        tcti: str,
        *,
        esapi_factory: Callable[..., Any] | None = None,
        template_factory: Callable[..., Any] | None = None,
        owner_hierarchy: Any | None = None,
        required_attributes: int | None = None,
        curve_id: int | None = None,
        ecc_algorithm: int | None = None,
        sha256_algorithm: int | None = None,
        ecdsa_scheme: int | None = None,
    ) -> None:
        if not isinstance(tcti, str) or not tcti.strip():
            raise ValueError("An explicit non-empty TCTI configuration is required")
        if len(tcti) > 512 or "\x00" in tcti:
            raise ValueError("TCTI configuration is invalid")
        self._tcti = tcti
        self._esapi_factory = esapi_factory
        self._template_factory = template_factory
        self._owner_hierarchy = owner_hierarchy
        self._required_attributes = required_attributes
        self._curve_id = curve_id
        self._ecc_algorithm = ecc_algorithm
        self._sha256_algorithm = sha256_algorithm
        self._ecdsa_scheme = ecdsa_scheme

    def _load_api(self) -> tuple[Any, Any, Any, int, int, int, int, int]:
        if (
            self._esapi_factory is not None
            and self._template_factory is not None
            and self._owner_hierarchy is not None
            and self._required_attributes is not None
            and self._curve_id is not None
            and self._ecc_algorithm is not None
            and self._sha256_algorithm is not None
            and self._ecdsa_scheme is not None
        ):
            return (
                self._esapi_factory,
                self._template_factory,
                self._owner_hierarchy,
                self._required_attributes,
                self._curve_id,
                self._ecc_algorithm,
                self._sha256_algorithm,
                self._ecdsa_scheme,
            )
        try:
            from tpm2_pytss import ESAPI, ESYS_TR, TPM2B_PUBLIC, TPM2_ALG, TPM2_ECC, TPMA_OBJECT
        except (ImportError, OSError) as exc:
            raise Tpm2KeyApiUnavailable(
                "tpm2-pytss and its native TSS libraries are required"
            ) from exc

        required = (
            TPMA_OBJECT.FIXEDTPM
            | TPMA_OBJECT.FIXEDPARENT
            | TPMA_OBJECT.SENSITIVEDATAORIGIN
            | TPMA_OBJECT.USERWITHAUTH
            | TPMA_OBJECT.SIGN_ENCRYPT
        )
        return (
            ESAPI,
            TPM2B_PUBLIC.parse,
            ESYS_TR.OWNER,
            int(required),
            int(TPM2_ECC.NIST_P256),
            int(TPM2_ALG.ECC),
            int(TPM2_ALG.SHA256),
            int(TPM2_ALG.ECDSA),
        )

    @staticmethod
    def _require(condition: bool, message: str) -> None:
        if not condition:
            raise Tpm2KeyProvisioningError(message)

    def create_and_validate(self) -> Tpm2P256PrimaryKeyReport:
        """Create a transient primary, verify its TPM-reported public area/name."""
        (
            esapi_factory,
            template_factory,
            owner_hierarchy,
            required_attributes,
            curve_id,
            ecc_algorithm,
            sha256_algorithm,
            ecdsa_scheme,
        ) = self._load_api()

        handle = None
        try:
            template = template_factory(
                "ecc256:ecdsa-sha256",
                objectAttributes=required_attributes,
                nameAlg="sha256",
            )
            with esapi_factory(tcti=self._tcti) as esys:
                handle, created_public, _creation_data, _creation_hash, _creation_ticket = (
                    esys.create_primary(None, template, owner_hierarchy)
                )
                read_public, read_name, qualified_name = esys.read_public(handle)
                created_area = created_public.publicArea
                read_area = read_public.publicArea

                self._require(
                    bytes(created_public.marshal()) == bytes(read_public.marshal()),
                    "TPM_ReadPublic public area differs from TPM2_CreatePrimary response",
                )
                self._require(
                    bytes(read_name.marshal()) == bytes(read_public.get_name().marshal()),
                    "TPM-reported Name does not match the public-area-derived Name",
                )
                self._require(
                    int(read_area.type) == ecc_algorithm,
                    "TPM key is not an ECC object",
                )
                self._require(
                    int(read_area.nameAlg) == sha256_algorithm,
                    "TPM key Name algorithm is not SHA-256",
                )
                attributes = int(read_area.objectAttributes)
                self._require(
                    attributes & required_attributes == required_attributes,
                    "TPM key is missing required fixed/non-exportability attributes",
                )
                self._require(
                    int(read_area.parameters.eccDetail.curveID) == curve_id,
                    "TPM key is not on the NIST P-256 curve",
                )
                scheme = read_area.parameters.eccDetail.scheme
                self._require(
                    int(scheme.scheme) == ecdsa_scheme,
                    "TPM key does not use the ECDSA signing scheme",
                )
                self._require(
                    int(scheme.details.ecdsa.hashAlg) == sha256_algorithm,
                    "TPM key does not use ECDSA with SHA-256",
                )
                point = read_area.unique.ecc
                public_x = bytes(point.x)
                public_y = bytes(point.y)
                self._require(
                    len(public_x) == 32 and len(public_y) == 32,
                    "TPM returned an invalid P-256 public point length",
                )
                self._require(
                    any(public_x) and any(public_y),
                    "TPM returned an empty P-256 public point",
                )

                return Tpm2P256PrimaryKeyReport(
                    public_area=bytes(read_public.marshal()),
                    name=bytes(read_name.marshal()),
                    qualified_name=bytes(qualified_name.marshal()),
                    object_attributes=attributes,
                    curve_id=curve_id,
                    name_algorithm=sha256_algorithm,
                    signature_scheme=ecdsa_scheme,
                    public_key_x=public_x,
                    public_key_y=public_y,
                )
        except Tpm2KeyProvisioningError:
            raise
        except Exception as exc:
            raise Tpm2KeyProvisioningError(
                "TPM P-256 primary-key creation or validation failed"
            ) from exc
        finally:
            if handle is not None:
                try:
                    # The ESAPI context may already be closing if creation failed.
                    # A flush failure is not hidden when the context remains usable.
                    esys.flush_context(handle)
                except Exception:
                    # ESAPI context teardown also releases transient resources.
                    pass
