"""TPM-wrapped P-256 child-key creation and reload validation.

The returned private blob is TPM-wrapped object data, not a plaintext private
scalar. It is still sensitive and must be stored with access controls. This
module does not persist blobs, sign, or enable an attestation provider.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any


class Tpm2ChildKeyError(RuntimeError):
    """Raised when TPM child-key creation or reload validation fails."""


class Tpm2ChildKeyApiUnavailable(Tpm2ChildKeyError):
    """Raised when tpm2-pytss or native TSS libraries are unavailable."""


@dataclass(frozen=True)
class Tpm2P256ChildKeyReport:
    """Validated TPM-wrapped child object and public identity."""

    private_blob: bytes
    public_blob: bytes
    public_area: bytes
    name: bytes
    qualified_name: bytes
    object_attributes: int
    public_key_x: bytes
    public_key_y: bytes
    provider_usable: bool = False


class Tpm2P256ChildKeyProvisioner:
    """Create a P-256 child under a reproducible owner primary and reload it.

    The owner primary is recreated from the hierarchy seed and fixed template
    for each operation. The child private blob is TPM-wrapped to that parent;
    callers must protect it as sensitive data. The transient child and parent
    handles are always flushed. No plaintext private scalar is exported.
    """

    def __init__(
        self,
        tcti: str,
        *,
        esapi_factory: Callable[..., Any] | None = None,
        template_factory: Callable[..., Any] | None = None,
        sensitive_create_factory: Callable[[], Any] | None = None,
        data_factory: Callable[[], Any] | None = None,
        pcr_selection_factory: Callable[[], Any] | None = None,
        private_blob_parser: Callable[[bytes], Any] | None = None,
        public_blob_parser: Callable[[bytes], Any] | None = None,
        owner_hierarchy: Any | None = None,
        required_attributes: int | None = None,
        storage_parent_attributes: int | None = None,
        ecc_algorithm: int | None = None,
        sha256_algorithm: int | None = None,
        curve_id: int | None = None,
        ecdsa_scheme: int | None = None,
    ) -> None:
        if not isinstance(tcti, str) or not tcti.strip():
            raise ValueError("An explicit non-empty TCTI configuration is required")
        if len(tcti) > 512 or "\x00" in tcti:
            raise ValueError("TCTI configuration is invalid")
        self._tcti = tcti
        self._injected = (
            esapi_factory,
            template_factory,
            sensitive_create_factory,
            data_factory,
            pcr_selection_factory,
            private_blob_parser,
            public_blob_parser,
            owner_hierarchy,
            required_attributes,
            storage_parent_attributes,
            ecc_algorithm,
            sha256_algorithm,
            curve_id,
            ecdsa_scheme,
        )

    def _load_api(self) -> tuple[Any, ...]:
        if all(value is not None for value in self._injected):
            return self._injected
        try:
            from tpm2_pytss import (
                ESAPI,
                ESYS_TR,
                TPM2_ALG,
                TPM2_ECC,
                TPM2B_DATA,
                TPM2B_PRIVATE,
                TPM2B_PUBLIC,
                TPM2B_SENSITIVE_CREATE,
                TPMA_OBJECT,
                TPML_PCR_SELECTION,
            )
        except (ImportError, OSError) as exc:
            raise Tpm2ChildKeyApiUnavailable(
                "tpm2-pytss and its native TSS libraries are required"
            ) from exc

        attributes = (
            TPMA_OBJECT.FIXEDTPM
            | TPMA_OBJECT.FIXEDPARENT
            | TPMA_OBJECT.SENSITIVEDATAORIGIN
            | TPMA_OBJECT.USERWITHAUTH
            | TPMA_OBJECT.SIGN_ENCRYPT
        )
        def parse_template(*args: Any, **kwargs: Any) -> Any:
            parsed = TPM2B_PUBLIC.parse(*args, **kwargs)
            return parsed[0] if isinstance(parsed, tuple) else parsed

        def parse_private_blob(value: bytes) -> Any:
            parsed = TPM2B_PRIVATE.unmarshal(value)
            return parsed[0] if isinstance(parsed, tuple) else parsed

        def parse_public_blob(value: bytes) -> Any:
            parsed = TPM2B_PUBLIC.unmarshal(value)
            return parsed[0] if isinstance(parsed, tuple) else parsed

        storage_attributes = int(
            TPMA_OBJECT.FIXEDTPM
            | TPMA_OBJECT.FIXEDPARENT
            | TPMA_OBJECT.SENSITIVEDATAORIGIN
            | TPMA_OBJECT.USERWITHAUTH
            | TPMA_OBJECT.RESTRICTED
            | TPMA_OBJECT.DECRYPT
        )
        return (
            ESAPI,
            parse_template,
            lambda: TPM2B_SENSITIVE_CREATE(),
            lambda: TPM2B_DATA(),
            lambda: TPML_PCR_SELECTION(),
            parse_private_blob,
            parse_public_blob,
            ESYS_TR.OWNER,
            int(attributes),
            storage_attributes,
            int(TPM2_ALG.ECC),
            int(TPM2_ALG.SHA256),
            int(TPM2_ECC.NIST_P256),
            int(TPM2_ALG.ECDSA),
        )

    @staticmethod
    def _require(condition: bool, message: str) -> None:
        if not condition:
            raise Tpm2ChildKeyError(message)

    def create_and_reload(self) -> Tpm2P256ChildKeyReport:
        """Create a child, reload its TPM-wrapped blob, and verify its identity."""
        (
            esapi_factory,
            template_factory,
            sensitive_create_factory,
            data_factory,
            pcr_selection_factory,
            private_blob_parser,
            public_blob_parser,
            owner_hierarchy,
            required_attributes,
            storage_parent_attributes,
            ecc_algorithm,
            sha256_algorithm,
            curve_id,
            ecdsa_scheme,
        ) = self._load_api()

        parent_handle = None
        child_handle = None
        try:
            # TPM2_Create requires a restricted-decrypt storage parent.
            # A signing primary cannot be used as a child-object parent.
            primary_template = template_factory(
                "rsa2048:aes128cfb",
                objectAttributes=storage_parent_attributes,
                nameAlg="sha256",
            )
            child_template = template_factory(
                "ecc256:ecdsa-sha256",
                objectAttributes=required_attributes,
                nameAlg="sha256",
            )
            with esapi_factory(tcti=self._tcti) as esys:
                try:
                    (
                        parent_handle,
                        _parent_public,
                        _parent_creation_data,
                        _parent_creation_hash,
                        _parent_creation_ticket,
                    ) = esys.create_primary(None, primary_template, owner_hierarchy)

                    (
                        private_object,
                        created_public,
                        _creation_data,
                        _creation_hash,
                        _creation_ticket,
                    ) = esys.create(
                        parent_handle,
                        sensitive_create_factory(),
                        child_template,
                        data_factory(),
                        pcr_selection_factory(),
                    )
                    private_blob = bytes(private_object.marshal())
                    public_blob = bytes(created_public.marshal())
                    self._require(bool(private_blob), "TPM returned an empty wrapped private blob")
                    self._require(bool(public_blob), "TPM returned an empty public blob")

                    child_handle = esys.load(
                        parent_handle,
                        private_blob_parser(private_blob),
                        public_blob_parser(public_blob),
                    )
                    read_public, read_name, qualified_name = esys.read_public(child_handle)
                    public_area = read_public.publicArea

                    self._require(
                        bytes(read_public.marshal()) == public_blob,
                        "Reloaded TPM public area differs from the created public blob",
                    )
                    self._require(
                        bytes(read_name.marshal()) == bytes(read_public.get_name().marshal()),
                        "Reloaded TPM Name does not match the public-area-derived Name",
                    )
                    self._require(
                        int(public_area.type) == ecc_algorithm,
                        "TPM child is not an ECC object",
                    )
                    self._require(
                        int(public_area.nameAlg) == sha256_algorithm,
                        "TPM child Name algorithm is not SHA-256",
                    )
                    attributes = int(public_area.objectAttributes)
                    self._require(
                        attributes & required_attributes == required_attributes,
                        "TPM child is missing required fixed-key attributes",
                    )
                    ecc_detail = public_area.parameters.eccDetail
                    self._require(
                        int(ecc_detail.curveID) == curve_id,
                        "TPM child is not on the NIST P-256 curve",
                    )
                    scheme = ecc_detail.scheme
                    self._require(
                        int(scheme.scheme) == ecdsa_scheme,
                        "TPM child does not use ECDSA",
                    )
                    self._require(
                        int(scheme.details.ecdsa.hashAlg) == sha256_algorithm,
                        "TPM child does not use ECDSA with SHA-256",
                    )
                    point = public_area.unique.ecc
                    public_x = bytes(point.x.buffer)
                    public_y = bytes(point.y.buffer)
                    self._require(
                        len(public_x) == 32 and len(public_y) == 32,
                        "TPM child returned an invalid P-256 public point",
                    )
                    self._require(
                        any(public_x) and any(public_y),
                        "TPM child returned an empty P-256 public point",
                    )

                    return Tpm2P256ChildKeyReport(
                        private_blob=private_blob,
                        public_blob=public_blob,
                        public_area=bytes(read_public.marshal()),
                        name=bytes(read_name.marshal()),
                        qualified_name=bytes(qualified_name.marshal()),
                        object_attributes=attributes,
                        public_key_x=public_x,
                        public_key_y=public_y,
                    )
                finally:
                    if child_handle is not None:
                        esys.flush_context(child_handle)
                    if parent_handle is not None:
                        esys.flush_context(parent_handle)
        except Tpm2ChildKeyError:
            raise
        except Exception as exc:
            raise Tpm2ChildKeyError(
                "TPM P-256 child-key creation or reload validation failed"
            ) from exc
