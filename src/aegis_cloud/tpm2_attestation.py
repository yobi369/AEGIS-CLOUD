"""TPM 2.0 trust and challenge-binding primitives.

These primitives do not parse or verify TPM2B_ATTEST structures, validate PCR
measurements, or prove TPM key residency. They are inputs to the later TPM
quote/certify verifier and deliberately cannot produce verified claims.
"""

import base64
import binascii
import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from uuid import UUID

TPM2_PROFILE_ID = "aegis-tpm2-quote-certify-v1"
TPM2_EVIDENCE_TYPE = "tpm2-quote-certify-v1"
_QUALIFYING_DATA_DOMAIN = b"AEGIS-TPM2-QUALIFYING-DATA-V1\x00"
_MAX_PUBLIC_KEY_DER_BYTES = 8192
_MAX_CHALLENGE_BYTES = 256


class TPM2TrustError(ValueError):
    """Raised when server-side TPM trust configuration cannot authorize a key."""


@dataclass(frozen=True)
class PinnedAttestationKey:
    """Server-provisioned AK pin; never construct this from submitted evidence."""

    device_identity: str
    public_key_der: bytes
    revoked: bool = False
    qualified_name: bytes | None = None

    def __post_init__(self) -> None:
        if not self.device_identity or len(self.device_identity) > 256:
            raise ValueError("device_identity must contain 1–256 characters")
        if not isinstance(self.public_key_der, bytes) or not (
            1 <= len(self.public_key_der) <= _MAX_PUBLIC_KEY_DER_BYTES
        ):
            raise ValueError("AK public key must be 1–8192 DER bytes")
        if self.qualified_name is not None and (
            not isinstance(self.qualified_name, bytes)
            or not 1 <= len(self.qualified_name) <= 128
        ):
            raise ValueError("AK qualified name must be 1–128 bytes")


def attestation_key_fingerprint(public_key_der: bytes) -> str:
    """Return the lowercase SHA-256 fingerprint of DER SubjectPublicKeyInfo."""
    if not isinstance(public_key_der, bytes) or not (
        1 <= len(public_key_der) <= _MAX_PUBLIC_KEY_DER_BYTES
    ):
        raise ValueError("AK public key must be 1–8192 DER bytes")
    return hashlib.sha256(public_key_der).hexdigest()


def resolve_pinned_attestation_key(
    submitted_public_key_der: bytes,
    *,
    trusted_pins: Mapping[str, PinnedAttestationKey],
) -> PinnedAttestationKey:
    """Resolve a submitted AK only against a server-owned fingerprint allowlist."""
    fingerprint = attestation_key_fingerprint(submitted_public_key_der)
    pin = trusted_pins.get(fingerprint)
    if pin is None:
        raise TPM2TrustError("unknown_attestation_key")
    if pin.revoked:
        raise TPM2TrustError("revoked_attestation_key")
    if not hashlib.sha256(pin.public_key_der).digest() == hashlib.sha256(
        submitted_public_key_der
    ).digest():
        raise TPM2TrustError("attestation_key_pin_mismatch")
    return pin


def decode_canonical_base64url(value: str, *, max_bytes: int) -> bytes:
    """Decode unpadded Base64URL with strict alphabet, size, and canonical checks."""
    if not isinstance(value, str) or not value or len(value) > ((max_bytes + 2) // 3) * 4:
        raise ValueError("invalid_base64url")
    allowed = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    if any(char not in allowed for char in value):
        raise ValueError("invalid_base64url")
    try:
        decoded = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, binascii.Error):
        raise ValueError("invalid_base64url") from None
    if len(decoded) > max_bytes:
        raise ValueError("oversized_base64url")
    canonical = base64.urlsafe_b64encode(decoded).decode("ascii").rstrip("=")
    if canonical != value:
        raise ValueError("noncanonical_base64url")
    return decoded


def derive_tpm2_qualifying_data(
    *,
    organization_id: UUID,
    agent_id: UUID,
    challenge_id: UUID,
    challenge_secret: bytes,
    purpose: str,
    signing_public_area: bytes,
    profile_id: str = TPM2_PROFILE_ID,
) -> bytes:
    """Derive the 32-byte TPM qualifyingData from server-authenticated values.

    The challenge secret is supplied by the server-side challenge record, not
    accepted from an evidence field. The public-area bytes are the exact TPM
    public-area serialization that the later verifier must parse and certify.
    """
    if not isinstance(challenge_secret, bytes) or not (
        16 <= len(challenge_secret) <= _MAX_CHALLENGE_BYTES
    ):
        raise ValueError("challenge_secret must contain 16–256 bytes")
    if not isinstance(signing_public_area, bytes) or not (
        1 <= len(signing_public_area) <= _MAX_PUBLIC_KEY_DER_BYTES
    ):
        raise ValueError("signing_public_area must contain 1–8192 bytes")
    if purpose not in {"device_enrollment", "signing_key_rotation"}:
        raise ValueError("unsupported_attestation_purpose")
    if profile_id != TPM2_PROFILE_ID:
        raise ValueError("unsupported_tpm2_profile")
    payload = {
        "agent_id": str(agent_id),
        "challenge_id": str(challenge_id),
        "challenge_secret_sha256": hashlib.sha256(challenge_secret).hexdigest(),
        "organization_id": str(organization_id),
        "profile": profile_id,
        "purpose": purpose,
        "signing_public_area_sha256": hashlib.sha256(signing_public_area).hexdigest(),
    }
    canonical = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")
    return hashlib.sha256(_QUALIFYING_DATA_DOMAIN + canonical).digest()
