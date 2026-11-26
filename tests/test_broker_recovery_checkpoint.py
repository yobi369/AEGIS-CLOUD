"""Tests for signed, portable broker recovery evidence checkpoints."""

from datetime import UTC, datetime
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from aegis_cloud.broker_recovery_checkpoint import (
    Ed25519CheckpointSigner,
    RecoveryCheckpointError,
    create_signed_checkpoint,
    export_checkpoint,
    public_key_bytes,
    verify_signed_checkpoint,
)
from aegis_cloud.sql_broker_recovery_evidence_store import RecoveryEvidenceVerification


def make_verification(**overrides):
    values = {
        "valid": True,
        "records_checked": 3,
        "terminal_hash": "a" * 64,
    }
    values.update(overrides)
    return RecoveryEvidenceVerification(**values)


def test_signed_checkpoint_round_trips_and_exports_deterministically():
    private_key = Ed25519PrivateKey.generate()
    signer = Ed25519CheckpointSigner({"test-key-1": private_key})
    tenant_id, job_id = uuid4(), uuid4()
    timestamp = datetime(2026, 11, 26, 9, 0, tzinfo=UTC)

    checkpoint = create_signed_checkpoint(
        tenant_id=tenant_id,
        job_id=job_id,
        sequence=3,
        verification=make_verification(),
        key_id="test-key-1",
        signer=signer,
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
    checkpoint = create_signed_checkpoint(
        tenant_id=uuid4(),
        job_id=uuid4(),
        sequence=3,
        verification=make_verification(),
        key_id="test-key-1",
        signer=signer,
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


def test_signed_checkpoint_requires_a_valid_complete_chain():
    private_key = Ed25519PrivateKey.generate()
    signer = Ed25519CheckpointSigner({"test-key-1": private_key})

    with pytest.raises(RecoveryCheckpointError, match="invalid evidence chain"):
        create_signed_checkpoint(
            tenant_id=uuid4(),
            job_id=uuid4(),
            sequence=3,
            verification=make_verification(valid=False),
            key_id="test-key-1",
            signer=signer,
        )

    with pytest.raises(RecoveryCheckpointError, match="does not match"):
        create_signed_checkpoint(
            tenant_id=uuid4(),
            job_id=uuid4(),
            sequence=4,
            verification=make_verification(),
            key_id="test-key-1",
            signer=signer,
        )


def test_signed_checkpoint_requires_available_signing_key():
    signer = Ed25519CheckpointSigner({})
    with pytest.raises(RecoveryCheckpointError, match="unavailable"):
        create_signed_checkpoint(
            tenant_id=uuid4(),
            job_id=uuid4(),
            sequence=3,
            verification=make_verification(),
            key_id="missing-key",
            signer=signer,
        )
