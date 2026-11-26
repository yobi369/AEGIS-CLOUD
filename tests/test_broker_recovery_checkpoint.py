"""Tests for signed, portable broker recovery evidence checkpoints."""

import hashlib
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from aegis_cloud.broker_recovery_checkpoint import (
    Ed25519CheckpointSigner,
    ImmutableCheckpointArchiveReceipt,
    RecoveryCheckpointError,
    archive_signed_checkpoint,
    create_signed_checkpoint,
    export_checkpoint,
    public_key_bytes,
    verify_signed_checkpoint,
)
from aegis_cloud.sql_broker_recovery_evidence_store import RecoveryEvidenceVerification


def make_verification(**overrides):
    values = {
        "valid": True,
        "tenant_id": uuid4(),
        "job_id": uuid4(),
        "records_checked": 3,
        "terminal_hash": "a" * 64,
    }
    values.update(overrides)
    return RecoveryEvidenceVerification(**values)


class _StaticEvidenceStore:
    def __init__(self, verification):
        self.verification = verification

    def verify(self, *, tenant_id, job_id):
        return self.verification


def make_signed_checkpoint(*, signer, key_id, sequence=3, verification=None, checkpointed_at=None):
    result = verification or make_verification()
    return create_signed_checkpoint(
        tenant_id=result.tenant_id,
        job_id=result.job_id,
        sequence=sequence,
        evidence_store=_StaticEvidenceStore(result),
        key_id=key_id,
        signer=signer,
        checkpointed_at=checkpointed_at,
    )


def test_signed_checkpoint_round_trips_and_exports_deterministically():
    private_key = Ed25519PrivateKey.generate()
    signer = Ed25519CheckpointSigner({"test-key-1": private_key})
    tenant_id, job_id = uuid4(), uuid4()
    timestamp = datetime(2026, 11, 26, 9, 0, tzinfo=UTC)

    checkpoint = make_signed_checkpoint(
        signer=signer,
        key_id="test-key-1",
        verification=make_verification(tenant_id=tenant_id, job_id=job_id),
        checkpointed_at=timestamp,
    )

    result = verify_signed_checkpoint(
        checkpoint,
        trusted_public_keys={"test-key-1": public_key_bytes(private_key.public_key())},
    )
    assert result.valid is True
    assert result.key_id == "test-key-1"
    assert export_checkpoint(checkpoint) == export_checkpoint(checkpoint)
    assert checkpoint.tenant_id == tenant_id
    assert checkpoint.job_id == job_id
    assert checkpoint.sequence == 3


def test_signed_checkpoint_rejects_tampered_claims_and_unknown_keys():
    private_key = Ed25519PrivateKey.generate()
    signer = Ed25519CheckpointSigner({"test-key-1": private_key})
    checkpoint = make_signed_checkpoint(
        signer=signer,
        key_id="test-key-1",
    )

    tampered = checkpoint.model_copy(update={"terminal_hash": "b" * 64})
    result = verify_signed_checkpoint(
        tampered,
        trusted_public_keys={"test-key-1": public_key_bytes(private_key.public_key())},
    )
    assert result.valid is False
    assert result.reason == "invalid_signature"

    unknown = verify_signed_checkpoint(checkpoint, trusted_public_keys={})
    assert unknown.valid is False
    assert unknown.reason == "untrusted_key_id"


def test_signed_checkpoint_rejects_verifier_identity_mismatch():
    private_key = Ed25519PrivateKey.generate()
    verification = make_verification()
    with pytest.raises(RecoveryCheckpointError, match="identity does not match"):
        create_signed_checkpoint(
            tenant_id=uuid4(),
            job_id=verification.job_id,
            sequence=3,
            evidence_store=_StaticEvidenceStore(verification),
            key_id="test-key-1",
            signer=Ed25519CheckpointSigner({"test-key-1": private_key}),
        )


def test_signed_checkpoint_requires_a_valid_complete_chain():
    private_key = Ed25519PrivateKey.generate()
    signer = Ed25519CheckpointSigner({"test-key-1": private_key})

    with pytest.raises(RecoveryCheckpointError, match="invalid evidence chain"):
        make_signed_checkpoint(
            signer=signer,
            key_id="test-key-1",
            verification=make_verification(valid=False),
        )

    with pytest.raises(RecoveryCheckpointError, match="does not match"):
        make_signed_checkpoint(
            signer=signer,
            key_id="test-key-1",
            sequence=4,
        )


def test_signed_checkpoint_requires_available_signing_key():
    signer = Ed25519CheckpointSigner({})
    with pytest.raises(RecoveryCheckpointError, match="unavailable"):
        make_signed_checkpoint(
            signer=signer,
            key_id="missing-key",
        )



class _FakeImmutableArchive:
    def __init__(self, *, locked=True, retention_delta=timedelta(days=365), wrong_digest=False):
        self.locked = locked
        self.retention_delta = retention_delta
        self.wrong_digest = wrong_digest

    def put_if_absent(self, *, object_key, body, retain_until):
        digest = hashlib.sha256(body).hexdigest()
        return ImmutableCheckpointArchiveReceipt(
            object_key=object_key,
            version_id="immutable-version-1",
            retention_until=retain_until + self.retention_delta - timedelta(days=365),
            object_locked=self.locked,
            sha256=("0" * 64 if self.wrong_digest else digest),
        )


def make_checkpoint(checkpointed_at=None):
    private_key = Ed25519PrivateKey.generate()
    return make_signed_checkpoint(
        signer=Ed25519CheckpointSigner({"archive-test-key": private_key}),
        key_id="archive-test-key",
        checkpointed_at=checkpointed_at or datetime.now(UTC),
    )


def test_checkpoint_archive_requires_locked_one_year_retention_and_matching_digest():
    checkpoint = make_checkpoint()
    receipt = archive_signed_checkpoint(
        checkpoint,
        archive=_FakeImmutableArchive(),
    )
    assert receipt.object_locked is True
    assert receipt.version_id == "immutable-version-1"
    assert receipt.object_key.endswith(f"{checkpoint.terminal_hash}.json")

    with pytest.raises(RecoveryCheckpointError, match="object lock"):
        archive_signed_checkpoint(
            checkpoint,
            archive=_FakeImmutableArchive(locked=False),
        )

    with pytest.raises(RecoveryCheckpointError, match="shorter than required"):
        archive_signed_checkpoint(
            checkpoint,
            archive=_FakeImmutableArchive(retention_delta=timedelta(days=364)),
        )

    with pytest.raises(RecoveryCheckpointError, match="digest"):
        archive_signed_checkpoint(
            checkpoint,
            archive=_FakeImmutableArchive(wrong_digest=True),
        )


def test_checkpoint_archive_rejects_retention_below_policy_minimum():
    with pytest.raises(RecoveryCheckpointError, match="at least one year"):
        archive_signed_checkpoint(
            make_checkpoint(),
            archive=_FakeImmutableArchive(),
            minimum_retention=timedelta(days=30),
        )



def test_old_checkpoint_archive_retention_starts_from_archive_time():
    old_checkpoint = make_checkpoint(datetime(2020, 1, 1, tzinfo=UTC))
    receipt = archive_signed_checkpoint(
        old_checkpoint,
        archive=_FakeImmutableArchive(),
    )
    assert receipt.retention_until >= datetime.now(UTC) + timedelta(days=364)
