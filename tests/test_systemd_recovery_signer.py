"""Tests for systemd credential-backed recovery observer key custody."""

import os
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from aegis_cloud.broker_recovery_inventory_attestation import (
    BrokerRecoveryAttestationError,
)
from aegis_cloud.systemd_recovery_signer import SystemdCredentialEd25519Signer


@pytest.fixture
def credential_directory(tmp_path):
    directory = tmp_path / "credentials"
    directory.mkdir(mode=0o700)
    os.chmod(directory, 0o700)
    return directory


def write_credential(directory: Path, name: str, key: Ed25519PrivateKey):
    raw = key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    path = directory / name
    path.write_bytes(raw)
    os.chmod(path, 0o400)
    return path


def make_signer(directory, *, key_id="observer-key-v1", name="observer-key-v1"):
    return SystemdCredentialEd25519Signer(
        credential_directory=directory,
        key_credentials={key_id: name},
        expected_owner_uid=os.geteuid(),
    )


def test_signer_uses_provisioned_ed25519_key(credential_directory):
    private_key = Ed25519PrivateKey.generate()
    write_credential(credential_directory, "observer-key-v1", private_key)
    payload = b"canonical recovery inventory"
    signature = make_signer(credential_directory).sign(
        key_id="observer-key-v1", payload=payload
    )
    private_key.public_key().verify(signature, payload)


def test_signer_rejects_unconfigured_key_id(credential_directory):
    with pytest.raises(BrokerRecoveryAttestationError, match="not provisioned"):
        make_signer(credential_directory).sign(key_id="unknown-key", payload=b"payload")


def test_signer_rejects_group_or_world_readable_credential(credential_directory):
    private_key = Ed25519PrivateKey.generate()
    path = write_credential(credential_directory, "observer-key-v1", private_key)
    os.chmod(path, 0o440)
    with pytest.raises(BrokerRecoveryAttestationError, match="protected 32-byte"):
        make_signer(credential_directory).sign(
            key_id="observer-key-v1", payload=b"payload"
        )


def test_signer_rejects_writable_credential(credential_directory):
    private_key = Ed25519PrivateKey.generate()
    path = write_credential(credential_directory, "observer-key-v1", private_key)
    os.chmod(path, 0o600)
    with pytest.raises(BrokerRecoveryAttestationError, match="protected 32-byte"):
        make_signer(credential_directory).sign(
            key_id="observer-key-v1", payload=b"payload"
        )


def test_signer_rejects_symlink_credential(credential_directory):
    private_key = Ed25519PrivateKey.generate()
    target = write_credential(credential_directory, "real-key", private_key)
    (credential_directory / "observer-key-v1").symlink_to(target)
    with pytest.raises(BrokerRecoveryAttestationError, match="unavailable or unsafe"):
        make_signer(credential_directory).sign(
            key_id="observer-key-v1", payload=b"payload"
        )


def test_signer_rejects_invalid_key_length(credential_directory):
    path = credential_directory / "observer-key-v1"
    path.write_bytes(b"x" * 31)
    os.chmod(path, 0o400)
    with pytest.raises(BrokerRecoveryAttestationError, match="protected 32-byte"):
        make_signer(credential_directory).sign(
            key_id="observer-key-v1", payload=b"payload"
        )


def test_signer_rejects_insecure_credential_directory(tmp_path):
    directory = tmp_path / "credentials"
    directory.mkdir(mode=0o755)
    os.chmod(directory, 0o755)
    private_key = Ed25519PrivateKey.generate()
    write_credential(directory, "observer-key-v1", private_key)
    with pytest.raises(BrokerRecoveryAttestationError, match="directory ownership"):
        make_signer(directory).sign(key_id="observer-key-v1", payload=b"payload")


def test_signer_requires_absolute_directory(tmp_path):
    with pytest.raises(ValueError, match="absolute path"):
        SystemdCredentialEd25519Signer(
            credential_directory=Path("relative/credentials"),
            key_credentials={"observer-key-v1": "observer-key-v1"},
        )


def test_signer_rejects_unsafe_credential_names(credential_directory):
    with pytest.raises(ValueError, match="credential name"):
        SystemdCredentialEd25519Signer(
            credential_directory=credential_directory,
            key_credentials={"observer-key-v1": "../private-key"},
        )


def test_signer_rejects_empty_payload(credential_directory):
    with pytest.raises(BrokerRecoveryAttestationError, match="non-empty"):
        make_signer(credential_directory).sign(
            key_id="observer-key-v1", payload=b""
        )
