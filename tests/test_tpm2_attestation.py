import base64
from uuid import uuid4

import pytest

from aegis_cloud.tpm2_attestation import (
    PinnedAttestationKey,
    TPM2TrustError,
    attestation_key_fingerprint,
    decode_canonical_base64url,
    derive_tpm2_qualifying_data,
    resolve_pinned_attestation_key,
)


def test_qualifying_data_is_deterministic_and_32_bytes():
    values = {
        "organization_id": uuid4(),
        "agent_id": uuid4(),
        "challenge_id": uuid4(),
        "challenge_secret": b"c" * 32,
        "purpose": "device_enrollment",
        "signing_public_area": b"tpm-public-area",
    }
    first = derive_tpm2_qualifying_data(**values)
    assert first == derive_tpm2_qualifying_data(**values)
    assert len(first) == 32


@pytest.mark.parametrize(
    ("field", "replacement"),
    [
        ("challenge_secret", b"d" * 32),
        ("purpose", "signing_key_rotation"),
        ("signing_public_area", b"substituted-public-area"),
    ],
)
def test_qualifying_data_changes_when_bound_value_changes(field, replacement):
    values = {
        "organization_id": uuid4(),
        "agent_id": uuid4(),
        "challenge_id": uuid4(),
        "challenge_secret": b"c" * 32,
        "purpose": "device_enrollment",
        "signing_public_area": b"tpm-public-area",
    }
    changed = dict(values)
    changed[field] = replacement
    assert derive_tpm2_qualifying_data(**values) != derive_tpm2_qualifying_data(**changed)


def test_qualifying_data_rejects_unsupported_purpose_and_short_challenge():
    common = {
        "organization_id": uuid4(),
        "agent_id": uuid4(),
        "challenge_id": uuid4(),
        "signing_public_area": b"public-area",
    }
    with pytest.raises(ValueError, match="challenge_secret"):
        derive_tpm2_qualifying_data(
            **common, challenge_secret=b"short", purpose="device_enrollment"
        )
    with pytest.raises(ValueError, match="purpose"):
        derive_tpm2_qualifying_data(**common, challenge_secret=b"x" * 32, purpose="other")


def test_pinned_ak_resolves_only_from_server_fingerprint():
    public_key = b"DER-SPKI-public-key"
    fingerprint = attestation_key_fingerprint(public_key)
    pin = PinnedAttestationKey("device-001", public_key)
    assert resolve_pinned_attestation_key(
        public_key, trusted_pins={fingerprint: pin}
    ) == pin


def test_unknown_and_revoked_ak_are_rejected():
    public_key = b"DER-SPKI-public-key"
    fingerprint = attestation_key_fingerprint(public_key)
    with pytest.raises(TPM2TrustError, match="unknown_attestation_key"):
        resolve_pinned_attestation_key(public_key, trusted_pins={})
    revoked = PinnedAttestationKey("device-001", public_key, revoked=True)
    with pytest.raises(TPM2TrustError, match="revoked_attestation_key"):
        resolve_pinned_attestation_key(public_key, trusted_pins={fingerprint: revoked})


def test_base64url_decoder_requires_canonical_unpadded_input():
    raw = b"valid-evidence"
    encoded = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    assert decode_canonical_base64url(encoded, max_bytes=64) == raw
    with pytest.raises(ValueError):
        decode_canonical_base64url(encoded + "=", max_bytes=64)
    with pytest.raises(ValueError):
        decode_canonical_base64url("%%%", max_bytes=64)


def test_tpm_quote_certify_rejects_missing_evidence_before_parsing():
    from aegis_cloud.tpm2_quote_certify import verify_tpm2_quote_certify_evidence

    with pytest.raises(TPM2TrustError, match="ak_public_key"):
        verify_tpm2_quote_certify_evidence(
            {},
            trusted_pins={},
            expected_qualifying_data=b"q" * 32,
            expected_pcr_selection=b"selection",
            expected_pcr_digest=b"digest",
        )


def test_tpm_quote_certify_requires_server_pinned_qualified_name():
    from aegis_cloud.tpm2_quote_certify import verify_tpm2_quote_certify_evidence

    public_key = b"DER-SPKI-public-key"
    fingerprint = attestation_key_fingerprint(public_key)
    encoded = base64.urlsafe_b64encode(public_key).decode("ascii").rstrip("=")
    evidence = {
        "ak_public_key": encoded,
        "signing_public_area": encoded,
        "quote": encoded,
        "quote_signature": encoded,
        "certify": encoded,
        "certify_signature": encoded,
    }
    pin = PinnedAttestationKey("device-001", public_key)
    with pytest.raises(TPM2TrustError, match="pinned_ak_qualified_name_required"):
        verify_tpm2_quote_certify_evidence(
            evidence,
            trusted_pins={fingerprint: pin},
            expected_qualifying_data=b"q" * 32,
            expected_pcr_selection=b"selection",
            expected_pcr_digest=b"digest",
        )
