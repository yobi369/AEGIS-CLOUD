"""Strict TPM 2.0 quote-plus-certify evidence verification.

The verifier accepts only a server-pinned Attestation Key and an explicit PCR
policy. It is intentionally not registered or enabled by application startup.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from aegis_cloud.tpm2_attestation import (
    PinnedAttestationKey,
    TPM2TrustError,
    decode_canonical_base64url,
    resolve_pinned_attestation_key,
)

_MAX_ATTESTATION_BYTES = 16_384
_MAX_SIGNATURE_BYTES = 4_096
_MAX_PUBLIC_AREA_BYTES = 8_192
_TPM_GENERATED_VALUE = 0xFF544347
_TPM_ST_ATTEST_CERTIFY = 0x8017
_TPM_ST_ATTEST_QUOTE = 0x8018
_TPM_ALG_SHA256 = 0x000B
_TPM_ALG_ECC = 0x0023
_TPM_ALG_ECDSA = 0x0018
_TPM_ECC_NIST_P256 = 0x0003
_TPMA_OBJECT_FIXED_TPM = 0x00000002
_TPMA_OBJECT_FIXED_PARENT = 0x00000010
_TPMA_OBJECT_SENSITIVE_DATA_ORIGIN = 0x00000020
_TPMA_OBJECT_SIGN_ENCRYPT = 0x00040000


@dataclass(frozen=True)
class TPM2VerifiedEvidence:
    """Verified key binding; not by itself a complete device trust-chain result."""

    device_identity: str
    signing_public_area: bytes
    signing_key_algorithm: str = "tpm-ecc-p256-ecdsa-sha256"


def _required_bytes(evidence: Mapping[str, object], field: str, limit: int) -> bytes:
    value = evidence.get(field)
    if not isinstance(value, str):
        raise TPM2TrustError("missing_or_invalid_" + field)
    try:
        return decode_canonical_base64url(value, max_bytes=limit)
    except ValueError:
        raise TPM2TrustError("invalid_" + field) from None


def _unmarshal_exact(structure: Any, payload: bytes, field: str) -> Any:
    try:
        parsed, consumed = structure.unmarshal(payload)
    except Exception:
        raise TPM2TrustError("malformed_" + field) from None
    if consumed != len(payload):
        raise TPM2TrustError("trailing_data_" + field)
    return parsed


def _bytes(value: Any, field: str) -> bytes:
    try:
        return bytes(value)
    except Exception:
        raise TPM2TrustError("malformed_" + field) from None


def _verify_attestation(
    *,
    attestation_raw: bytes,
    signature_raw: bytes,
    expected_type: int,
    expected_qualifying_data: bytes,
    expected_qualified_signer: bytes,
    ak_public: Any,
    types: Any,
    field: str,
) -> Any:
    attestation = _unmarshal_exact(types.TPMS_ATTEST, attestation_raw, field)
    signature = _unmarshal_exact(types.TPMT_SIGNATURE, signature_raw, field + "_signature")
    if int(attestation.magic) != _TPM_GENERATED_VALUE:
        raise TPM2TrustError("invalid_tpm_generated_magic")
    if int(attestation.type) != expected_type:
        raise TPM2TrustError("wrong_attestation_type")
    if _bytes(attestation.qualifiedSigner, "qualified_signer") != expected_qualified_signer:
        raise TPM2TrustError("qualified_signer_mismatch")
    if _bytes(attestation.extraData, "extra_data") != expected_qualifying_data:
        raise TPM2TrustError("qualifying_data_mismatch")
    try:
        signature.verify_signature(ak_public, attestation_raw)
    except Exception:
        raise TPM2TrustError("invalid_attestation_signature") from None
    return attestation


def verify_tpm2_quote_certify_evidence(
    evidence: Mapping[str, object],
    *,
    trusted_pins: Mapping[str, PinnedAttestationKey],
    expected_qualifying_data: bytes,
    expected_pcr_selection: bytes,
    expected_pcr_digest: bytes,
) -> TPM2VerifiedEvidence:
    """Verify quote and certify signatures, key Name, challenge, and PCR policy.

    All trust and PCR policy inputs are server-owned. Evidence values are
    untrusted Base64URL strings. The optional tpm2-pytss dependency is loaded
    lazily so non-TPM deployments do not need native TPM libraries installed.
    """
    if not isinstance(evidence, Mapping):
        raise TPM2TrustError("invalid_evidence")
    if len(expected_qualifying_data) != 32:
        raise ValueError("expected_qualifying_data must be exactly 32 bytes")
    if not expected_pcr_selection or not expected_pcr_digest:
        raise ValueError("PCR selection and digest policy are required")

    ak_der = _required_bytes(evidence, "ak_public_key", _MAX_PUBLIC_AREA_BYTES)
    signing_public_area = _required_bytes(
        evidence, "signing_public_area", _MAX_PUBLIC_AREA_BYTES
    )
    quote_raw = _required_bytes(evidence, "quote", _MAX_ATTESTATION_BYTES)
    quote_signature_raw = _required_bytes(
        evidence, "quote_signature", _MAX_SIGNATURE_BYTES
    )
    certify_raw = _required_bytes(evidence, "certify", _MAX_ATTESTATION_BYTES)
    certify_signature_raw = _required_bytes(
        evidence, "certify_signature", _MAX_SIGNATURE_BYTES
    )

    pin = resolve_pinned_attestation_key(ak_der, trusted_pins=trusted_pins)
    qualified_name = getattr(pin, "qualified_name", None)
    if not isinstance(qualified_name, bytes) or not qualified_name:
        raise TPM2TrustError("pinned_ak_qualified_name_required")

    try:
        from tpm2_pytss.types import (
            TPM2B_PUBLIC,
            TPMT_PUBLIC,
            TPMT_SIGNATURE,
            TPMS_ATTEST,
        )
    except ImportError:
        raise TPM2TrustError("tpm2_pytss_unavailable") from None

    class _Types:
        pass

    _Types.TPMS_ATTEST = TPMS_ATTEST
    _Types.TPMT_SIGNATURE = TPMT_SIGNATURE

    try:
        ak_public = TPM2B_PUBLIC.from_pem(
            ak_der,
            nameAlg=_TPM_ALG_SHA256,
            objectAttributes=_TPMA_OBJECT_SIGN_ENCRYPT,
        )
        signing_area, consumed = TPMT_PUBLIC.unmarshal(signing_public_area)
    except Exception:
        raise TPM2TrustError("invalid_tpm_public_area") from None
    if consumed != len(signing_public_area):
        raise TPM2TrustError("trailing_data_signing_public_area")

    public_type = int(signing_area.type)
    name_algorithm = int(signing_area.nameAlg)
    attributes = int(signing_area.objectAttributes)
    required_attributes = (
        _TPMA_OBJECT_FIXED_TPM
        | _TPMA_OBJECT_FIXED_PARENT
        | _TPMA_OBJECT_SENSITIVE_DATA_ORIGIN
        | _TPMA_OBJECT_SIGN_ENCRYPT
    )
    if public_type != _TPM_ALG_ECC or name_algorithm != _TPM_ALG_SHA256:
        raise TPM2TrustError("unsupported_signing_key_type_or_name_algorithm")
    if attributes & required_attributes != required_attributes:
        raise TPM2TrustError("signing_key_missing_required_tpm_attributes")
    ecc = signing_area.parameters.eccDetail
    if int(ecc.curveID) != _TPM_ECC_NIST_P256:
        raise TPM2TrustError("unsupported_signing_key_curve")
    if int(ecc.scheme.scheme) != _TPM_ALG_ECDSA:
        raise TPM2TrustError("unsupported_signing_key_scheme")
    if int(ecc.scheme.details.ecdsa.hashAlg) != _TPM_ALG_SHA256:
        raise TPM2TrustError("unsupported_signing_key_hash")

    signing_public = TPM2B_PUBLIC(publicArea=signing_area)
    try:
        signing_name = _bytes(signing_public.get_name(), "signing_key_name")
    except Exception:
        raise TPM2TrustError("unable_to_calculate_signing_key_name") from None

    quote = _verify_attestation(
        attestation_raw=quote_raw,
        signature_raw=quote_signature_raw,
        expected_type=_TPM_ST_ATTEST_QUOTE,
        expected_qualifying_data=expected_qualifying_data,
        expected_qualified_signer=qualified_name,
        ak_public=ak_public,
        types=_Types,
        field="quote",
    )
    certify = _verify_attestation(
        attestation_raw=certify_raw,
        signature_raw=certify_signature_raw,
        expected_type=_TPM_ST_ATTEST_CERTIFY,
        expected_qualifying_data=expected_qualifying_data,
        expected_qualified_signer=qualified_name,
        ak_public=ak_public,
        types=_Types,
        field="certify",
    )

    quote_info = quote.attested.quote
    if _bytes(quote_info.pcrSelect.marshal(), "pcr_selection") != expected_pcr_selection:
        raise TPM2TrustError("pcr_selection_policy_mismatch")
    if _bytes(quote_info.pcrDigest, "pcr_digest") != expected_pcr_digest:
        raise TPM2TrustError("pcr_digest_policy_mismatch")
    certify_name = _bytes(certify.attested.certify.name, "certified_name")
    if certify_name != signing_name:
        raise TPM2TrustError("certified_signing_key_name_mismatch")

    return TPM2VerifiedEvidence(
        device_identity=pin.device_identity,
        signing_public_area=signing_public_area,
    )
