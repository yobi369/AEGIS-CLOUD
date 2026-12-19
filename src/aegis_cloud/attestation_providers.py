"""Fail-closed boundary for explicitly configured attestation verifier providers.

This module defines the trusted adapter contract only. It does not implement TPM,
HSM, certificate-chain, quote, PCR, or firmware-measurement verification.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal, Protocol
from uuid import UUID

AssuranceLevel = Literal["test_only", "hardware_verified"]


class AttestationProviderError(ValueError):
    """Evidence rejected at the provider boundary with a stable reason code."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class AttestationVerificationContext:
    """Identity and challenge values supplied by the authenticated server."""

    agent_id: UUID
    challenge_id: UUID
    purpose: str


@dataclass(frozen=True)
class VerifiedAttestationClaims:
    """Claims returned only after a trusted provider completes verification."""

    profile_id: str
    agent_id: UUID
    challenge_id: UUID
    purpose: str
    signing_key_algorithm: str
    signing_public_key: str
    assurance_level: AssuranceLevel
    device_identity: str | None = None


class AttestationVerifier(Protocol):
    """Trusted verifier adapter; implementations must validate cryptography and policy."""

    @property
    def profile_id(self) -> str:
        """Exact versioned profile identifier accepted by this provider."""

    @property
    def evidence_type(self) -> str:
        """Exact evidence type expected by this provider."""

    @property
    def assurance_level(self) -> AssuranceLevel:
        """Assurance level the provider can establish, not a client-supplied claim."""

    def verify(
        self,
        evidence: Mapping[str, object],
        context: AttestationVerificationContext,
    ) -> VerifiedAttestationClaims:
        """Verify signature, trust, revocation, freshness, identity, and policy."""


def verify_attestation_evidence(
    evidence: Mapping[str, object],
    *,
    context: AttestationVerificationContext,
    providers: Mapping[str, AttestationVerifier],
    enabled_profiles: frozenset[str],
) -> VerifiedAttestationClaims:
    """Dispatch to one explicitly enabled verifier and validate its returned bindings.

    Provider implementations are trusted code and must independently validate all
    profile-specific cryptographic evidence. This dispatcher never infers hardware
    assurance from evidence fields and never falls back to another provider.
    """
    if not isinstance(evidence, Mapping):
        raise AttestationProviderError("invalid_evidence")

    profile_id = evidence.get("profile")
    evidence_type = evidence.get("evidence_type")
    if not isinstance(profile_id, str) or not profile_id:
        raise AttestationProviderError("invalid_profile")
    if profile_id not in enabled_profiles:
        raise AttestationProviderError("profile_disabled")

    provider = providers.get(profile_id)
    if provider is None:
        raise AttestationProviderError("provider_unavailable")
    if provider.profile_id != profile_id:
        raise AttestationProviderError("provider_profile_mismatch")
    if not isinstance(evidence_type, str) or evidence_type != provider.evidence_type:
        raise AttestationProviderError("evidence_type_mismatch")
    if provider.assurance_level not in {"test_only", "hardware_verified"}:
        raise AttestationProviderError("unsupported_assurance_level")

    try:
        claims = provider.verify(evidence, context)
    except AttestationProviderError:
        raise
    except Exception:
        # Do not leak verifier internals or attempt a weaker provider.
        raise AttestationProviderError("verification_failed") from None

    if not isinstance(claims, VerifiedAttestationClaims):
        raise AttestationProviderError("invalid_provider_result")
    if claims.profile_id != profile_id:
        raise AttestationProviderError("verified_profile_mismatch")
    if claims.agent_id != context.agent_id:
        raise AttestationProviderError("agent_binding_mismatch")
    if claims.challenge_id != context.challenge_id:
        raise AttestationProviderError("challenge_binding_mismatch")
    if claims.purpose != context.purpose:
        raise AttestationProviderError("purpose_binding_mismatch")
    if claims.assurance_level != provider.assurance_level:
        raise AttestationProviderError("assurance_level_mismatch")
    if not claims.signing_key_algorithm or not claims.signing_public_key:
        raise AttestationProviderError("missing_signing_key")
    if claims.assurance_level == "hardware_verified" and not claims.device_identity:
        raise AttestationProviderError("missing_verified_device_identity")

    return claims
