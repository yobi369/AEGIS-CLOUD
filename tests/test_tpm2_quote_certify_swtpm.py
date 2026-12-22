from __future__ import annotations

import base64
import os

import pytest

from aegis_cloud.tpm2_attestation import (
    PinnedAttestationKey,
    TPM2TrustError,
    attestation_key_fingerprint,
)
from aegis_cloud.tpm2_quote_certify import verify_tpm2_quote_certify_evidence


def _b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def test_verifier_accepts_real_swtpm_quote_and_certify_vectors():
    tcti = os.environ.get("AEGIS_TPM2_TEST_TCTI")
    if not tcti:
        pytest.skip("AEGIS_TPM2_TEST_TCTI is not configured")

    from tpm2_pytss import (
        ESAPI,
        TPM2_ALG,
        TPM2_SU,
        TPM2B_PUBLIC,
        TPMA_OBJECT,
        TPML_PCR_SELECTION,
        TPMS_ATTEST,
        TPMT_SIG_SCHEME,
    )

    qualifying_data = b"AEGIS-swtpm-positive-vector-0001"[:32]
    pcr_selection = TPML_PCR_SELECTION.parse("sha256:0,1,2,3")
    required_attrs = (
        TPMA_OBJECT.FIXEDTPM
        | TPMA_OBJECT.FIXEDPARENT
        | TPMA_OBJECT.SENSITIVEDATAORIGIN
        | TPMA_OBJECT.SIGN_ENCRYPT
        | TPMA_OBJECT.USERWITHAUTH
    )
    ak_attrs = required_attrs | TPMA_OBJECT.RESTRICTED

    with ESAPI(tcti=tcti) as esys:
        esys.startup(TPM2_SU.CLEAR)
        storage_handle = None
        ak_handle = None
        signing_handle = None
        try:
            storage_handle, _, _, _, _ = esys.create_primary(None)
            ak_template = TPM2B_PUBLIC.parse(
                "ecc256:ecdsa-sha256",
                nameAlg=TPM2_ALG.SHA256,
                objectAttributes=ak_attrs,
            )
            ak_template.publicArea.parameters.eccDetail.symmetric.algorithm = (
                TPM2_ALG.NULL
            )
            ak_template.publicArea.parameters.eccDetail.kdf.scheme = TPM2_ALG.NULL
            ak_private, ak_public, _, _, _ = esys.create(
                storage_handle, None, ak_template
            )
            ak_handle = esys.load(storage_handle, ak_private, ak_public)

            signing_template = TPM2B_PUBLIC.parse(
                "ecc256:ecdsa-sha256",
                nameAlg=TPM2_ALG.SHA256,
                objectAttributes=required_attrs,
            )
            signing_template.publicArea.parameters.eccDetail.symmetric.algorithm = (
                TPM2_ALG.NULL
            )
            private, signing_public, _, _, _ = esys.create(
                storage_handle, None, signing_template
            )
            signing_handle = esys.load(storage_handle, private, signing_public)

            quote, quote_signature = esys.quote(
                ak_handle, pcr_selection, qualifying_data
            )
            certify, certify_signature = esys.certify(
                signing_handle,
                ak_handle,
                qualifying_data,
                TPMT_SIG_SCHEME(scheme=TPM2_ALG.NULL),
            )

            quote_attest, quote_consumed = TPMS_ATTEST.unmarshal(bytes(quote))
            assert quote_consumed == len(bytes(quote))
            assert int(quote_attest.type) == 0x8018

            evidence = {
                "ak_public_key": _b64url(ak_public.to_der()),
                "signing_public_area": _b64url(signing_public.publicArea.marshal()),
                "quote": _b64url(bytes(quote)),
                "quote_signature": _b64url(quote_signature.marshal()),
                "certify": _b64url(bytes(certify)),
                "certify_signature": _b64url(certify_signature.marshal()),
            }
            _, _, ak_qualified_name = esys.read_public(ak_handle)
            ak_qualified_name = bytes(ak_qualified_name)
            fingerprint = attestation_key_fingerprint(ak_public.to_der())
            pin = PinnedAttestationKey(
                device_identity="swtpm-test-device",
                public_key_der=ak_public.to_der(),
                qualified_name=ak_qualified_name,
            )

            verified = verify_tpm2_quote_certify_evidence(
                evidence,
                trusted_pins={fingerprint: pin},
                expected_qualifying_data=qualifying_data,
                expected_pcr_selection=quote_attest.attested.quote.pcrSelect.marshal(),
                expected_pcr_digest=bytes(quote_attest.attested.quote.pcrDigest),
            )

            assert verified.device_identity == "swtpm-test-device"
            assert verified.signing_public_area == signing_public.publicArea.marshal()

            tampered_signature = dict(evidence)
            signature_bytes = bytearray(
                base64.urlsafe_b64decode(
                    tampered_signature["quote_signature"] + "=="
                )
            )
            signature_bytes[-1] ^= 0x01
            tampered_signature["quote_signature"] = _b64url(bytes(signature_bytes))
            with pytest.raises(TPM2TrustError, match="invalid_attestation_signature"):
                verify_tpm2_quote_certify_evidence(
                    tampered_signature,
                    trusted_pins={fingerprint: pin},
                    expected_qualifying_data=qualifying_data,
                    expected_pcr_selection=quote_attest.attested.quote.pcrSelect.marshal(),
                    expected_pcr_digest=bytes(quote_attest.attested.quote.pcrDigest),
                )

            with pytest.raises(TPM2TrustError, match="qualifying_data_mismatch"):
                verify_tpm2_quote_certify_evidence(
                    evidence,
                    trusted_pins={fingerprint: pin},
                    expected_qualifying_data=b"x" * 32,
                    expected_pcr_selection=quote_attest.attested.quote.pcrSelect.marshal(),
                    expected_pcr_digest=bytes(quote_attest.attested.quote.pcrDigest),
                )

            with pytest.raises(TPM2TrustError, match="pcr_digest_policy_mismatch"):
                verify_tpm2_quote_certify_evidence(
                    evidence,
                    trusted_pins={fingerprint: pin},
                    expected_qualifying_data=qualifying_data,
                    expected_pcr_selection=quote_attest.attested.quote.pcrSelect.marshal(),
                    expected_pcr_digest=b"\x00" * 32,
                )
        finally:
            if signing_handle is not None:
                esys.flush_context(signing_handle)
            if ak_handle is not None:
                esys.flush_context(ak_handle)
            if storage_handle is not None:
                esys.flush_context(storage_handle)
