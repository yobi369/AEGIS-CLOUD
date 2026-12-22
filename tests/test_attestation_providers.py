from collections.abc import Mapping
from uuid import uuid4

import pytest

from aegis_cloud.attestation_providers import (
    AttestationProviderError,
    AttestationVerificationContext,
    VerifiedAttestationClaims,
    verify_attestation_evidence,
)


class FakeVerifier:
    profile_id = "example-hardware-v1"
    evidence_type = "example-quote"
    assurance_level = "hardware_verified"

    def __init__(self, *, claims=None, error=None):
        self.claims = claims
        self.error = error
        self.calls = 0

    def verify(self, evidence: Mapping[str, object], context: AttestationVerificationContext):
        self.calls += 1
        if self.error:
            raise self.error
        return self.claims


def setup_case():
    context = AttestationVerificationContext(
        agent_id=uuid4(),
        challenge_id=uuid4(),
        purpose="device_enrollment",
    )
    claims = VerifiedAttestationClaims(
        profile_id="example-hardware-v1",
        agent_id=context.agent_id,
        challenge_id=context.challenge_id,
        purpose=context.purpose,
        signing_key_algorithm="ed25519",
        signing_public_key="verified-public-key",
        assurance_level="hardware_verified",
        device_identity="verified-device-identity",
    )
    evidence = {
        "profile": "example-hardware-v1",
        "evidence_type": "example-quote",
        # This untrusted field must not be used to establish assurance.
        "hardware_backed": False,
    }
    return context, claims, evidence


def test_dispatches_only_to_exact_enabled_provider():
    context, claims, evidence = setup_case()
    provider = FakeVerifier(claims=claims)

    result = verify_attestation_evidence(
        evidence,
        context=context,
        providers={provider.profile_id: provider},
        enabled_profiles=frozenset({provider.profile_id}),
    )

    assert result == claims
    assert provider.calls == 1


def test_disabled_profile_is_rejected_before_provider_call():
    context, claims, evidence = setup_case()
    provider = FakeVerifier(claims=claims)

    with pytest.raises(AttestationProviderError, match="profile_disabled"):
        verify_attestation_evidence(
            evidence,
            context=context,
            providers={provider.profile_id: provider},
            enabled_profiles=frozenset(),
        )

    assert provider.calls == 0


def test_unknown_profile_does_not_fall_back_to_another_provider():
    context, claims, evidence = setup_case()
    provider = FakeVerifier(claims=claims)
    evidence["profile"] = "unknown-profile-v9"

    with pytest.raises(AttestationProviderError, match="provider_unavailable"):
        verify_attestation_evidence(
            evidence,
            context=context,
            providers={provider.profile_id: provider},
            enabled_profiles=frozenset({"unknown-profile-v9", provider.profile_id}),
        )

    assert provider.calls == 0


def test_evidence_type_mismatch_is_rejected():
    context, claims, evidence = setup_case()
    provider = FakeVerifier(claims=claims)
    evidence["evidence_type"] = "unrelated-format"

    with pytest.raises(AttestationProviderError, match="evidence_type_mismatch"):
        verify_attestation_evidence(
            evidence,
            context=context,
            providers={provider.profile_id: provider},
            enabled_profiles=frozenset({provider.profile_id}),
        )

    assert provider.calls == 0


@pytest.mark.parametrize(
    ("field", "value", "reason"),
    [
        ("agent_id", uuid4(), "agent_binding_mismatch"),
        ("challenge_id", uuid4(), "challenge_binding_mismatch"),
        ("purpose", "signing_key_rotation", "purpose_binding_mismatch"),
        ("assurance_level", "test_only", "assurance_level_mismatch"),
    ],
)
def test_provider_result_must_match_authenticated_context(field, value, reason):
    context, claims, evidence = setup_case()
    provider = FakeVerifier(claims=claims)
    altered = {
        "profile_id": claims.profile_id,
        "agent_id": claims.agent_id,
        "challenge_id": claims.challenge_id,
        "purpose": claims.purpose,
        "signing_key_algorithm": claims.signing_key_algorithm,
        "signing_public_key": claims.signing_public_key,
        "assurance_level": claims.assurance_level,
        "device_identity": claims.device_identity,
    }
    altered[field] = value
    provider.claims = VerifiedAttestationClaims(**altered)

    with pytest.raises(AttestationProviderError, match=reason):
        verify_attestation_evidence(
            evidence,
            context=context,
            providers={provider.profile_id: provider},
            enabled_profiles=frozenset({provider.profile_id}),
        )


def test_hardware_assurance_requires_verified_device_identity():
    context, claims, evidence = setup_case()
    provider = FakeVerifier(
        claims=VerifiedAttestationClaims(
            profile_id=claims.profile_id,
            agent_id=claims.agent_id,
            challenge_id=claims.challenge_id,
            purpose=claims.purpose,
            signing_key_algorithm=claims.signing_key_algorithm,
            signing_public_key=claims.signing_public_key,
            assurance_level="hardware_verified",
        )
    )

    with pytest.raises(AttestationProviderError, match="missing_verified_device_identity"):
        verify_attestation_evidence(
            evidence,
            context=context,
            providers={provider.profile_id: provider},
            enabled_profiles=frozenset({provider.profile_id}),
        )


def test_provider_exception_fails_closed_without_fallback():
    context, claims, evidence = setup_case()
    provider = FakeVerifier(error=RuntimeError("sensitive verifier internals"))

    with pytest.raises(AttestationProviderError, match="verification_failed") as error:
        verify_attestation_evidence(
            evidence,
            context=context,
            providers={provider.profile_id: provider},
            enabled_profiles=frozenset({provider.profile_id}),
        )

    assert "sensitive verifier internals" not in str(error.value)
    assert provider.calls == 1
