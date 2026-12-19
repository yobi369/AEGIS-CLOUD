import base64
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from aegis_cloud.agent_keystore import (
    OSKeyringEd25519Signer,
    OSKeyringECDSAP256Signer,
    SigningKeyStoreError,
    _is_supported_backend,
)


class SecretServiceBackend:
    __module__ = "keyring.backends.SecretService"
    priority = 1

    def __init__(self):
        self.values = {}

    def set_password(self, service, username, password):
        self.values[(service, username)] = password

    def get_password(self, service, username):
        return self.values.get((service, username))

    def delete_password(self, service, username):
        del self.values[(service, username)]


class InsecureBackend(SecretServiceBackend):
    __module__ = "keyring.backends.fail"
    priority = 0


def _private_key_b64url(private_key):
    raw = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def test_supported_backend_policy_rejects_fallback_backend():
    assert _is_supported_backend(SecretServiceBackend())
    assert not _is_supported_backend(InsecureBackend())


def test_signer_imports_and_uses_key_without_disk_storage(monkeypatch):
    import aegis_cloud.agent_keystore as module

    backend = SecretServiceBackend()
    monkeypatch.setattr(module.keyring, "get_keyring", lambda: backend)
    signer = OSKeyringEd25519Signer()
    agent_id, key_id = uuid4(), uuid4()
    private_key = Ed25519PrivateKey.generate()
    signer.import_private_key(
        agent_id=agent_id,
        key_id=key_id,
        private_key_b64url=_private_key_b64url(private_key),
    )
    message = b"AEGIS test message"
    signature = signer.sign(agent_id=agent_id, key_id=key_id, message=message)
    private_key.public_key().verify(signature, message)
    assert len(backend.values) == 1


def test_signer_fails_closed_for_insecure_backend(monkeypatch):
    import aegis_cloud.agent_keystore as module

    monkeypatch.setattr(module.keyring, "get_keyring", lambda: InsecureBackend())
    with pytest.raises(SigningKeyStoreError, match="unsupported or insecure"):
        OSKeyringEd25519Signer()


def test_signer_fails_when_key_is_missing(monkeypatch):
    import aegis_cloud.agent_keystore as module

    monkeypatch.setattr(module.keyring, "get_keyring", lambda: SecretServiceBackend())
    signer = OSKeyringEd25519Signer()
    with pytest.raises(SigningKeyStoreError, match="not enrolled"):
        signer.sign(agent_id=uuid4(), key_id=uuid4(), message=b"test")


def test_signer_deletes_retired_key(monkeypatch):
    import aegis_cloud.agent_keystore as module

    backend = SecretServiceBackend()
    monkeypatch.setattr(module.keyring, "get_keyring", lambda: backend)
    signer = OSKeyringEd25519Signer()
    agent_id, key_id = uuid4(), uuid4()
    private_key = Ed25519PrivateKey.generate()
    signer.import_private_key(
        agent_id=agent_id,
        key_id=key_id,
        private_key_b64url=_private_key_b64url(private_key),
    )
    signer.delete_key(agent_id=agent_id, key_id=key_id)
    assert not backend.values



def test_signer_refuses_to_overwrite_an_existing_key(monkeypatch):
    import aegis_cloud.agent_keystore as module

    backend = SecretServiceBackend()
    monkeypatch.setattr(module.keyring, "get_keyring", lambda: backend)
    signer = OSKeyringEd25519Signer()
    agent_id, key_id = uuid4(), uuid4()
    first_key = Ed25519PrivateKey.generate()
    second_key = Ed25519PrivateKey.generate()
    signer.import_private_key(
        agent_id=agent_id,
        key_id=key_id,
        private_key_b64url=_private_key_b64url(first_key),
    )
    with pytest.raises(SigningKeyStoreError, match="already exists"):
        signer.import_private_key(
            agent_id=agent_id,
            key_id=key_id,
            private_key_b64url=_private_key_b64url(second_key),
        )
    signature = signer.sign(agent_id=agent_id, key_id=key_id, message=b"original")
    first_key.public_key().verify(signature, b"original")



def test_ecdsa_signer_imports_and_uses_p256_key(monkeypatch):
    import aegis_cloud.agent_keystore as module

    backend = SecretServiceBackend()
    monkeypatch.setattr(module.keyring, "get_keyring", lambda: backend)
    signer = OSKeyringECDSAP256Signer()
    agent_id, key_id = uuid4(), uuid4()
    private_key = ec.generate_private_key(ec.SECP256R1())
    raw = private_key.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    encoded = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    signer.import_private_key(
        agent_id=agent_id, key_id=key_id, private_key_b64url=encoded
    )
    message = b"AEGIS ECDSA test message"
    signature = signer.sign(agent_id=agent_id, key_id=key_id, message=message)
    private_key.public_key().verify(signature, message, ec.ECDSA(hashes.SHA256()))
    assert len(backend.values) == 1


def test_ecdsa_signer_rejects_non_p256_key(monkeypatch):
    import aegis_cloud.agent_keystore as module

    monkeypatch.setattr(module.keyring, "get_keyring", lambda: SecretServiceBackend())
    signer = OSKeyringECDSAP256Signer()
    private_key = ec.generate_private_key(ec.SECP384R1())
    raw = private_key.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    encoded = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    with pytest.raises(ValueError, match="not NIST P-256"):
        signer.import_private_key(
            agent_id=uuid4(), key_id=uuid4(), private_key_b64url=encoded
        )
