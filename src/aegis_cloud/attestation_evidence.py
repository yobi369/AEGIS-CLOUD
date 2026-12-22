"""Strict evidence verification primitives; software profile is test-only, never hardware proof."""

import base64
import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy.orm import Session

from aegis_cloud.attestation_challenges import consume_attestation_challenge

SOFTWARE_TEST_PROFILE = "aegis-test-ed25519-v1"
_DOMAIN = b"AEGIS-ATTESTATION-TEST-V1\n"
_REQUIRED_FIELDS = frozenset(
    {
        "profile",
        "root_id",
        "challenge_id",
        "challenge",
        "agent_id",
        "purpose",
        "issued_at",
        "nonce",
        "signing_key_algorithm",
        "signing_public_key",
        "subject",
        "signature",
    }
)


class AttestationVerificationError(ValueError):
    """Evidence rejected with a stable, non-sensitive reason code."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class VerifiedTestAttestation:
    """Verified software-test evidence; explicitly not a hardware attestation."""

    challenge_id: UUID
    agent_id: UUID
    purpose: str
    root_id: str
    signing_key_algorithm: str
    signing_public_key: str
    subject: str
    evidence_digest: str


def _decode_b64url(value: object, *, expected_length: int | None = None) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise AttestationVerificationError("malformed_encoding")
    padded = value + "=" * (-len(value) % 4)
    try:
        decoded = base64.b64decode(padded, altchars=b"-_", validate=True)
    except (ValueError, TypeError):
        raise AttestationVerificationError("malformed_encoding") from None
    if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != value:
        raise AttestationVerificationError("noncanonical_encoding")
    if expected_length is not None and len(decoded) != expected_length:
        raise AttestationVerificationError("invalid_key_or_signature_length")
    return decoded


def _canonical_payload(evidence: Mapping[str, object]) -> bytes:
    unsigned = {key: value for key, value in evidence.items() if key != "signature"}
    try:
        return json.dumps(
            unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("ascii")
    except (TypeError, ValueError, UnicodeEncodeError):
        raise AttestationVerificationError("malformed_payload") from None


def verify_software_test_attestation(
    session: Session,
    *,
    authenticated_agent_id: UUID,
    evidence: Mapping[str, object],
    trusted_roots: Mapping[str, bytes],
    revoked_root_ids: frozenset[str] = frozenset(),
    allow_software_test_profile: bool = False,
    now: datetime | None = None,
) -> VerifiedTestAttestation:
    """Verify explicitly test-only Ed25519 evidence, then atomically consume its challenge.

    This verifier does not parse TPM quotes, certificates, HSM attestations, PCRs,
    firmware measurements, or hardware-backed key claims. It must never be enabled
    as a production hardware-attestation substitute.
    """
    if not allow_software_test_profile:
        raise AttestationVerificationError("test_profile_disabled")
    if not isinstance(evidence, Mapping) or frozenset(evidence) != _REQUIRED_FIELDS:
        raise AttestationVerificationError("invalid_evidence_fields")
    if evidence.get("profile") != SOFTWARE_TEST_PROFILE:
        raise AttestationVerificationError("unsupported_profile")

    root_id = evidence.get("root_id")
    if not isinstance(root_id, str) or not 1 <= len(root_id) <= 128:
        raise AttestationVerificationError("invalid_root_id")
    if root_id in revoked_root_ids:
        raise AttestationVerificationError("revoked_trust_root")
    root_key = trusted_roots.get(root_id)
    if not isinstance(root_key, bytes) or len(root_key) != 32:
        raise AttestationVerificationError("untrusted_root")

    try:
        challenge_id = UUID(str(evidence["challenge_id"]))
        agent_id = UUID(str(evidence["agent_id"]))
    except (ValueError, TypeError, AttributeError):
        raise AttestationVerificationError("invalid_identity_binding") from None
    if str(challenge_id) != evidence["challenge_id"] or str(agent_id) != evidence["agent_id"]:
        raise AttestationVerificationError("noncanonical_identity")
    if agent_id != authenticated_agent_id:
        raise AttestationVerificationError("agent_binding_mismatch")

    purpose = evidence.get("purpose")
    if not isinstance(purpose, str) or purpose not in {"device_enrollment", "signing_key_rotation"}:
        raise AttestationVerificationError("unsupported_purpose")
    challenge = evidence.get("challenge")
    if not isinstance(challenge, str) or not 32 <= len(challenge) <= 128:
        raise AttestationVerificationError("invalid_challenge")

    issued_at = evidence.get("issued_at")
    if isinstance(issued_at, bool) or not isinstance(issued_at, int):
        raise AttestationVerificationError("invalid_issue_time")
    checked_at = now or datetime.now(UTC)
    if checked_at.tzinfo is None or checked_at.utcoffset() is None:
        raise AttestationVerificationError("invalid_verifier_clock")
    if abs(checked_at.timestamp() - issued_at) > 60:
        raise AttestationVerificationError("stale_evidence")

    nonce = evidence.get("nonce")
    if not isinstance(nonce, str) or not re.fullmatch(r"[A-Za-z0-9_-]{16,128}", nonce):
        raise AttestationVerificationError("invalid_nonce")
    if evidence.get("signing_key_algorithm") != "ed25519":
        raise AttestationVerificationError("unsupported_signing_algorithm")
    public_key_text = evidence.get("signing_public_key")
    _public_key_bytes = _decode_b64url(public_key_text, expected_length=32)
    subject = evidence.get("subject")
    if not isinstance(subject, str) or not 1 <= len(subject) <= 128:
        raise AttestationVerificationError("invalid_subject")

    signature = _decode_b64url(evidence.get("signature"), expected_length=64)
    try:
        Ed25519PublicKey.from_public_bytes(root_key).verify(
            signature, _DOMAIN + _canonical_payload(evidence)
        )
    except InvalidSignature:
        raise AttestationVerificationError("invalid_evidence_signature") from None
    except ValueError:
        raise AttestationVerificationError("invalid_trust_key") from None

    # Evidence is authenticated and policy-checked before the one-time DB transition.
    consumed = consume_attestation_challenge(
        session,
        agent_id=authenticated_agent_id,
        challenge_id=challenge_id,
        challenge=challenge,
        purpose=purpose,
        now=checked_at,
    )
    if not consumed:
        raise AttestationVerificationError("challenge_invalid_expired_or_replayed")

    return VerifiedTestAttestation(
        challenge_id=challenge_id,
        agent_id=agent_id,
        purpose=purpose,
        root_id=root_id,
        signing_key_algorithm="ed25519",
        signing_public_key=public_key_text,
        subject=subject,
        evidence_digest=hashlib.sha256(_DOMAIN + _canonical_payload(evidence)).hexdigest(),
    )
