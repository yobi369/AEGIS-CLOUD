"""Tests for signed and freshness-bounded host preflight attestations."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from aegis_cloud.host_preflight import HostPreflightSnapshot
from aegis_cloud.host_preflight_attestation import (
    Ed25519HostPreflightVerifier,
    HostPreflightAttestationError,
    create_host_preflight_attestation,
)


def make_snapshot(*, observed_at=None, **overrides):
    values = {
        "host_ref": "linux-kvm-host-01",
        "observed_at": observed_at or datetime.now(UTC) - timedelta(seconds=10),
        "linux_host": True,
        "kvm_device_present": True,
        "kvm_device_accessible": True,
        "firecracker_binary_verified": True,
        "jailer_binary_verified": True,
        "runtime_identity_unprivileged": True,
        "cgroup_v2_available": True,
        "seccomp_available": True,
        "network_namespace_available": True,
        "tap_device_support_available": True,
        "guest_artifacts_verified": True,
        "seccomp_profile_verified": True,
        "network_egress_policy_verified": True,
        "artifact_store_read_only": True,
        "teardown_policy_verified": True,
        "clock_offset_ms": 10,
        "available_cpu_millis": 4000,
        "available_memory_mb": 8192,
        "available_disk_mb": 50_000,
    }
    values.update(overrides)
    return HostPreflightSnapshot(**values)


class MemoryChallengeStore:
    def __init__(self):
        self._consumed = set()

    def consume(self, *, scope_id, key_id, nonce, expires_at):
        value = (scope_id, key_id, nonce)
        if value in self._consumed:
            return False
        self._consumed.add(value)
        return True


class LocalHostAttestor:
    def __init__(self, private_key):
        self.private_key = private_key

    def sign(self, *, key_id, payload):
        assert key_id == "host-attestor-01"
        return self.private_key.sign(payload)


def create_attestation(
    snapshot, private_key, *, issued_at=None, expires_at=None, challenge=None
):
    return create_host_preflight_attestation(
        snapshot=snapshot,
        key_id="host-attestor-01",
        signer=LocalHostAttestor(private_key),
        challenge=challenge or uuid4(),
        issued_at=issued_at,
        expires_at=expires_at,
    )


def test_valid_signed_host_snapshot_is_attested_and_evaluated():
    private_key = Ed25519PrivateKey.generate()
    snapshot = make_snapshot()
    now = datetime.now(UTC)
    attestation = create_attestation(
        snapshot,
        private_key,
        issued_at=now,
        expires_at=now + timedelta(minutes=2),
    )
    public_key = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    report = Ed25519HostPreflightVerifier(
        {"host-attestor-01": public_key}
    ).verify(
        attestation,
        expected_host_ref=snapshot.host_ref,
        expected_challenge=attestation.challenge,
        replay_store=MemoryChallengeStore(),
        now=now,
    )
    assert report.attested is True
    assert report.eligible is True
    assert report.host_ref == snapshot.host_ref
    assert len(report.checks) >= 10


def test_tampered_host_observation_and_unknown_attestor_fail_closed():
    private_key = Ed25519PrivateKey.generate()
    snapshot = make_snapshot()
    now = datetime.now(UTC)
    attestation = create_attestation(snapshot, private_key, issued_at=now)
    public_key = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    verifier = Ed25519HostPreflightVerifier({"host-attestor-01": public_key})

    tampered = attestation.model_copy(
        update={
            "snapshot": snapshot.model_copy(
                update={"kvm_device_accessible": False}
            )
        }
    )
    with pytest.raises(HostPreflightAttestationError, match="signature is invalid"):
        verifier.verify(
            tampered,
            expected_host_ref=snapshot.host_ref,
            expected_challenge=attestation.challenge,
            replay_store=MemoryChallengeStore(),
            now=now,
        )

    with pytest.raises(HostPreflightAttestationError, match="not trusted"):
        Ed25519HostPreflightVerifier({}).verify(
            attestation,
            expected_host_ref=snapshot.host_ref,
            expected_challenge=attestation.challenge,
            replay_store=MemoryChallengeStore(),
            now=now,
        )


def test_stale_expired_future_and_wrong_host_attestations_are_rejected():
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    verifier = Ed25519HostPreflightVerifier({"host-attestor-01": public_key})
    now = datetime.now(UTC)

    stale = create_attestation(
        make_snapshot(observed_at=now - timedelta(minutes=10)),
        private_key,
        issued_at=now,
    )
    with pytest.raises(HostPreflightAttestationError, match="stale"):
        verifier.verify(
            stale,
            expected_host_ref="linux-kvm-host-01",
            expected_challenge=stale.challenge,
            replay_store=MemoryChallengeStore(),
            now=now,
        )

    expired = create_attestation(
        make_snapshot(observed_at=now - timedelta(minutes=4)),
        private_key,
        issued_at=now - timedelta(minutes=3),
        expires_at=now - timedelta(seconds=1),
    )
    with pytest.raises(HostPreflightAttestationError, match="expired"):
        verifier.verify(
            expired,
            expected_host_ref="linux-kvm-host-01",
            expected_challenge=expired.challenge,
            replay_store=MemoryChallengeStore(),
            now=now,
        )

    valid = create_attestation(make_snapshot(), private_key, issued_at=now)
    with pytest.raises(HostPreflightAttestationError, match="does not match"):
        verifier.verify(
            valid,
            expected_host_ref="different-host",
            expected_challenge=valid.challenge,
            replay_store=MemoryChallengeStore(),
            now=now,
        )

    future = create_attestation(
        make_snapshot(observed_at=now + timedelta(minutes=1)),
        private_key,
        issued_at=now + timedelta(minutes=1),
    )
    with pytest.raises(HostPreflightAttestationError, match="future"):
        verifier.verify(
            future,
            expected_host_ref="linux-kvm-host-01",
            expected_challenge=future.challenge,
            replay_store=MemoryChallengeStore(),
            now=now,
        )


def test_signed_but_ineligible_snapshot_is_attested_not_admitted():
    private_key = Ed25519PrivateKey.generate()
    snapshot = make_snapshot(guest_artifacts_verified=False)
    now = datetime.now(UTC)
    attestation = create_attestation(snapshot, private_key, issued_at=now)
    public_key = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    report = Ed25519HostPreflightVerifier(
        {"host-attestor-01": public_key}
    ).verify(
        attestation,
        expected_host_ref=snapshot.host_ref,
        expected_challenge=attestation.challenge,
        replay_store=MemoryChallengeStore(),
        now=now,
    )
    assert report.attested is True
    assert report.eligible is False
    assert any(
        check.name == "guest_artifacts" and not check.passed
        for check in report.checks
    )


def test_host_attestation_requires_short_validity_and_aware_times():
    private_key = Ed25519PrivateKey.generate()
    snapshot = make_snapshot()
    now = datetime.now(UTC)
    signer = LocalHostAttestor(private_key)

    with pytest.raises(HostPreflightAttestationError, match="no longer than five"):
        create_host_preflight_attestation(
            snapshot=snapshot,
            key_id="host-attestor-01",
            signer=signer,
            challenge=uuid4(),
            issued_at=now,
            expires_at=now + timedelta(minutes=6),
        )

    with pytest.raises(HostPreflightAttestationError, match="timezone-aware"):
        create_host_preflight_attestation(
            snapshot=snapshot,
            key_id="host-attestor-01",
            signer=signer,
            challenge=uuid4(),
            issued_at=datetime.now(),
        )



def test_host_attestation_rejects_replayed_challenge():
    private_key = Ed25519PrivateKey.generate()
    snapshot = make_snapshot()
    now = datetime.now(UTC)
    attestation = create_attestation(snapshot, private_key, issued_at=now)
    public_key = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    verifier = Ed25519HostPreflightVerifier({"host-attestor-01": public_key})
    challenge_store = MemoryChallengeStore()

    verifier.verify(
        attestation,
        expected_host_ref=snapshot.host_ref,
        expected_challenge=attestation.challenge,
        replay_store=challenge_store,
        now=now,
    )
    with pytest.raises(HostPreflightAttestationError, match="already been consumed"):
        verifier.verify(
            attestation,
            expected_host_ref=snapshot.host_ref,
            expected_challenge=attestation.challenge,
            replay_store=challenge_store,
            now=now,
        )

    with pytest.raises(HostPreflightAttestationError, match="challenge does not match"):
        verifier.verify(
            attestation,
            expected_host_ref=snapshot.host_ref,
            expected_challenge=uuid4(),
            replay_store=MemoryChallengeStore(),
            now=now,
        )



def test_host_attestation_fails_closed_when_challenge_store_is_unavailable():
    private_key = Ed25519PrivateKey.generate()
    snapshot = make_snapshot()
    now = datetime.now(UTC)
    attestation = create_attestation(snapshot, private_key, issued_at=now)
    public_key = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    verifier = Ed25519HostPreflightVerifier({"host-attestor-01": public_key})

    class UnavailableChallengeStore:
        def consume(self, **kwargs):
            raise RuntimeError("database unavailable")

    with pytest.raises(HostPreflightAttestationError, match="store is unavailable"):
        verifier.verify(
            attestation,
            expected_host_ref=snapshot.host_ref,
            expected_challenge=attestation.challenge,
            replay_store=UnavailableChallengeStore(),
            now=now,
        )

@pytest.mark.parametrize(
    ("maximum_snapshot_age", "maximum_future_skew"),
    [
        (timedelta(minutes=6), timedelta(seconds=30)),
        (timedelta(minutes=5), timedelta(seconds=31)),
        (timedelta(0), timedelta(seconds=30)),
        (timedelta(minutes=5), timedelta(seconds=-1)),
    ],
)
def test_host_attestation_freshness_bounds_cannot_be_relaxed(
    maximum_snapshot_age, maximum_future_skew
):
    private_key = Ed25519PrivateKey.generate()
    snapshot = make_snapshot()
    now = datetime.now(UTC)
    attestation = create_attestation(snapshot, private_key, issued_at=now)
    public_key = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    verifier = Ed25519HostPreflightVerifier({"host-attestor-01": public_key})

    with pytest.raises(HostPreflightAttestationError, match="may be tightened"):
        verifier.verify(
            attestation,
            expected_host_ref=snapshot.host_ref,
            expected_challenge=attestation.challenge,
            replay_store=MemoryChallengeStore(),
            now=now,
            maximum_snapshot_age=maximum_snapshot_age,
            maximum_future_skew=maximum_future_skew,
        )
