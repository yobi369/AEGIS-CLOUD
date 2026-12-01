"""Tests for signed broker recovery resource inventory attestations."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError
from sqlalchemy.orm import sessionmaker

from aegis_cloud.broker_recovery_inventory_attestation import (
    BrokerRecoveryAttestationError,
    Ed25519BrokerRecoveryInventoryVerifier,
    RecoveryInventoryProbe,
    RecoveryInventoryResource,
    RecoveryProbeKind,
    SqlBrokerRecoveryInventoryChallengeStore,
    TrustedRecoveryObserverKey,
    create_broker_recovery_inventory_attestation,
)


class FakeSigner:
    def __init__(self, private_key):
        self.private_key = private_key

    def sign(self, *, key_id, payload):
        assert key_id == "observer-key-1"
        return self.private_key.sign(payload)


class OneTimeChallengeStore:
    def __init__(self):
        self.used = set()

    def consume(self, *, scope_id, key_id, nonce, expires_at):
        marker = (scope_id, key_id, nonce)
        if marker in self.used:
            return False
        self.used.add(marker)
        return True


@pytest.fixture
def recovery_context():
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return {
        "private_key": private_key,
        "verifier": Ed25519BrokerRecoveryInventoryVerifier(
            {
                "observer-key-1": TrustedRecoveryObserverKey(
                    observer_id="independent-host-observer",
                    public_key=public_key,
                )
            }
        ),
        "tenant_id": uuid4(),
        "job_id": uuid4(),
        "attempt_id": uuid4(),
        "host_ref": "linux-host-17",
        "challenge": uuid4(),
        "now": datetime.now(UTC),
        "challenge_store": OneTimeChallengeStore(),
    }


def make_probes(
    *,
    tenant_id=None,
    job_id=None,
    attempt_id=None,
    host_ref=None,
    resource_kind=None,
    complete=True,
):
    probes = []
    for kind in RecoveryProbeKind:
        resources = ()
        if kind == resource_kind:
            resources = (
                RecoveryInventoryResource(
                    resource_id="resource-1",
                    owner_tenant_id=tenant_id,
                    owner_job_id=job_id,
                    owner_launch_attempt_id=attempt_id,
                    owner_host_ref=host_ref,
                    process_start_identity=(
                        "pid:812:start:991827"
                        if kind == RecoveryProbeKind.PROCESSES
                        else None
                    ),
                ),
            )
        probes.append(
            RecoveryInventoryProbe(
                kind=kind,
                complete=complete if kind == RecoveryProbeKind.CGROUPS else True,
                resources=resources,
                error_code=(
                    "probe_timeout"
                    if kind == RecoveryProbeKind.CGROUPS and not complete
                    else None
                ),
            )
        )
    return tuple(probes)


def create_attestation(context, *, probes=None, observed_at=None, issued_at=None, expires_at=None):
    return create_broker_recovery_inventory_attestation(
        tenant_id=context["tenant_id"],
        job_id=context["job_id"],
        launch_attempt_id=context["attempt_id"],
        host_ref=context["host_ref"],
        observer_id="independent-host-observer",
        key_id="observer-key-1",
        challenge=context["challenge"],
        probes=probes
        or make_probes(),
        signer=FakeSigner(context["private_key"]),
        observed_at=observed_at,
        issued_at=issued_at,
        expires_at=expires_at,
    )


def verify(context, attestation, *, challenge=None, now=None):
    return context["verifier"].verify(
        attestation,
        expected_tenant_id=context["tenant_id"],
        expected_job_id=context["job_id"],
        expected_launch_attempt_id=context["attempt_id"],
        expected_host_ref=context["host_ref"],
        expected_observer_id="independent-host-observer",
        expected_challenge=challenge or context["challenge"],
        challenge_store=context["challenge_store"],
        now=now or context["now"],
    )


def test_complete_empty_inventory_confirms_absence_only_after_all_probes(recovery_context):
    attestation = create_attestation(recovery_context)
    report = verify(recovery_context, attestation)
    assert report.inventory_complete is True
    assert report.resource_count == 0
    assert report.resource_absence_confirmed is True
    assert report.ownership_ambiguous is False


def test_inventory_reports_job_owned_resources_without_authorizing_cleanup(recovery_context):
    context = recovery_context
    probes = make_probes(
        tenant_id=context["tenant_id"],
        job_id=context["job_id"],
        attempt_id=context["attempt_id"],
        host_ref=context["host_ref"],
        resource_kind=RecoveryProbeKind.PROCESSES,
    )
    attestation = create_attestation(context, probes=probes)
    report = verify(context, attestation)
    assert report.resource_count == 1
    assert report.all_resources_match_job is True
    assert report.resource_absence_confirmed is False
    assert report.ownership_ambiguous is False


def test_inventory_marks_resources_with_unproven_ownership_ambiguous(recovery_context):
    attestation = create_attestation(
        recovery_context,
        probes=make_probes(resource_kind=RecoveryProbeKind.TAP_DEVICES),
    )
    report = verify(recovery_context, attestation)
    assert report.resource_count == 1
    assert report.all_resources_match_job is False
    assert report.ownership_ambiguous is True
    assert report.resource_absence_confirmed is False


def test_incomplete_probe_never_confirms_resource_absence(recovery_context):
    attestation = create_attestation(
        recovery_context,
        probes=make_probes(complete=False),
    )
    report = verify(recovery_context, attestation)
    assert report.inventory_complete is False
    assert report.resource_absence_confirmed is False
    assert report.ownership_ambiguous is True


def test_inventory_identity_and_challenge_are_bound(recovery_context):
    attestation = create_attestation(recovery_context)
    with pytest.raises(BrokerRecoveryAttestationError, match="identity"):
        recovery_context["verifier"].verify(
            attestation,
            expected_tenant_id=uuid4(),
            expected_job_id=recovery_context["job_id"],
            expected_launch_attempt_id=recovery_context["attempt_id"],
            expected_host_ref=recovery_context["host_ref"],
            expected_observer_id="independent-host-observer",
            expected_challenge=recovery_context["challenge"],
            challenge_store=recovery_context["challenge_store"],
            now=recovery_context["now"],
        )
    with pytest.raises(BrokerRecoveryAttestationError, match="challenge"):
        verify(recovery_context, attestation, challenge=uuid4())


def test_inventory_observer_identity_is_bound(recovery_context):
    attestation = create_attestation(recovery_context)
    with pytest.raises(BrokerRecoveryAttestationError, match="identity"):
        recovery_context["verifier"].verify(
            attestation,
            expected_tenant_id=recovery_context["tenant_id"],
            expected_job_id=recovery_context["job_id"],
            expected_launch_attempt_id=recovery_context["attempt_id"],
            expected_host_ref=recovery_context["host_ref"],
            expected_observer_id="different-observer",
            expected_challenge=recovery_context["challenge"],
            challenge_store=recovery_context["challenge_store"],
            now=recovery_context["now"],
        )


def test_inventory_signature_covers_all_resource_claims(recovery_context):
    attestation = create_attestation(recovery_context)
    changed_probe = attestation.probes[0].model_copy(
        update={"complete": False, "error_code": "tampered"}
    )
    tampered = attestation.model_copy(
        update={"probes": (changed_probe, *attestation.probes[1:])}
    )
    with pytest.raises(BrokerRecoveryAttestationError, match="signature"):
        verify(recovery_context, tampered)


def test_inventory_challenge_is_one_time(recovery_context):
    attestation = create_attestation(recovery_context)
    verify(recovery_context, attestation)
    with pytest.raises(BrokerRecoveryAttestationError, match="already been consumed"):
        verify(recovery_context, attestation)


def test_stale_inventory_is_rejected(recovery_context):
    context = recovery_context
    old = context["now"] - timedelta(minutes=3)
    attestation = create_attestation(
        context,
        observed_at=old,
        issued_at=old,
        expires_at=context["now"] + timedelta(minutes=1),
    )
    with pytest.raises(BrokerRecoveryAttestationError, match="stale"):
        verify(context, attestation)


def test_sql_challenge_store_commits_one_time_consumption(db_session):
    engine = db_session.get_bind()
    if engine.dialect.name != "postgresql":
        pytest.skip("durable recovery challenge storage requires PostgreSQL")
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    store = SqlBrokerRecoveryInventoryChallengeStore(factory)
    expires_at = datetime.now(UTC) + timedelta(minutes=2)
    challenge = uuid4()
    arguments = {
        "scope_id": "broker-recovery:" + "a" * 64,
        "key_id": "broker-recovery-inventory:" + "b" * 64,
        "nonce": challenge,
        "expires_at": expires_at,
    }

    assert store.consume(**arguments) is True
    # A fresh database session must observe the committed one-time use.
    assert SqlBrokerRecoveryInventoryChallengeStore(factory).consume(**arguments) is False
    # Scope separation prevents a nonce in one host/job context blocking another.
    assert store.consume(
        **{**arguments, "scope_id": "broker-recovery:" + "c" * 64}
    ) is True


def test_sql_challenge_store_allows_only_one_concurrent_consumer(db_session):
    engine = db_session.get_bind()
    if engine.dialect.name != "postgresql":
        pytest.skip("atomic recovery challenge consumption requires PostgreSQL")
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    store = SqlBrokerRecoveryInventoryChallengeStore(factory)
    arguments = {
        "scope_id": "broker-recovery:" + "d" * 64,
        "key_id": "broker-recovery-inventory:" + "e" * 64,
        "nonce": uuid4(),
        "expires_at": datetime.now(UTC) + timedelta(minutes=2),
    }
    start = Barrier(2)

    def consume_once():
        start.wait(timeout=5)
        return store.consume(**arguments)

    with ThreadPoolExecutor(max_workers=2) as workers:
        outcomes = list(workers.map(lambda _index: consume_once(), range(2)))

    assert sorted(outcomes) == [False, True]


def test_naive_timestamps_are_rejected_before_signing(recovery_context):
    naive = datetime.now()
    with pytest.raises(BrokerRecoveryAttestationError, match="timezone-aware"):
        create_attestation(recovery_context, issued_at=naive)


def test_resource_count_per_probe_is_bounded():
    resources = tuple(
        RecoveryInventoryResource(resource_id=f"resource-{index}")
        for index in range(257)
    )
    with pytest.raises(ValidationError):
        RecoveryInventoryProbe(
            kind=RecoveryProbeKind.PROCESSES,
            complete=True,
            resources=resources,
        )


def test_total_signed_inventory_payload_is_bounded(recovery_context):
    context = recovery_context
    probes = []
    for kind in RecoveryProbeKind:
        resources = tuple(
            RecoveryInventoryResource(
                resource_id=f"{index:04d}" + "x" * 252,
                owner_tenant_id=context["tenant_id"],
                owner_job_id=context["job_id"],
                owner_launch_attempt_id=context["attempt_id"],
                owner_host_ref=context["host_ref"],
                process_start_identity="p" * 160,
            )
            for index in range(256)
        )
        probes.append(
            RecoveryInventoryProbe(
                kind=kind,
                complete=True,
                resources=resources,
            )
        )

    with pytest.raises(BrokerRecoveryAttestationError, match="size limit"):
        create_attestation(context, probes=tuple(probes))


def test_duplicate_probe_kinds_are_rejected(recovery_context):
    probes = make_probes()
    with pytest.raises(ValueError, match="duplicate probe kinds"):
        create_attestation(recovery_context, probes=probes + (probes[0],))



def test_trusted_signing_key_is_bound_to_expected_observer_identity(recovery_context):
    context = recovery_context
    attestation = create_attestation(context)
    wrong_binding = Ed25519BrokerRecoveryInventoryVerifier(
        {
            "observer-key-1": TrustedRecoveryObserverKey(
                observer_id="different-observer",
                public_key=context["private_key"].public_key().public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw,
                ),
            )
        }
    )
    with pytest.raises(
        BrokerRecoveryAttestationError, match="not trusted for this observer"
    ):
        wrong_binding.verify(
            attestation,
            expected_tenant_id=context["tenant_id"],
            expected_job_id=context["job_id"],
            expected_launch_attempt_id=context["attempt_id"],
            expected_host_ref=context["host_ref"],
            expected_observer_id="independent-host-observer",
            expected_challenge=context["challenge"],
            challenge_store=context["challenge_store"],
            now=context["now"],
        )


def test_trusted_observer_key_requires_exact_ed25519_public_key_length():
    with pytest.raises(ValidationError):
        TrustedRecoveryObserverKey(
            observer_id="independent-host-observer",
            public_key=b"too-short",
        )
