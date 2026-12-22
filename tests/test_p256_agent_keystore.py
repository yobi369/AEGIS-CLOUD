import base64
from uuid import uuid4

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from aegis_cloud.agent_keystore import (
    OSKeyringP256Signer,
    SigningKeyStoreError,
)

ORDER = int("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)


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
    raw = private_key.private_numbers().private_value.to_bytes(32, "big")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _decode_public_key(encoded):
    return base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))


def test_p256_signer_imports_exports_and_signs_canonical_p1363(monkeypatch):
    import aegis_cloud.agent_keystore as module

    backend = SecretServiceBackend()
    monkeypatch.setattr(module.keyring, "get_keyring", lambda: backend)
    signer = OSKeyringP256Signer()
    agent_id, key_id = uuid4(), uuid4()
    private_key = ec.generate_private_key(ec.SECP256R1())
    signer.import_private_key(
        agent_id=agent_id,
        key_id=key_id,
        private_key_b64url=_private_key_b64url(private_key),
    )

    encoded_public = signer.public_key(agent_id=agent_id, key_id=key_id)
    assert len(_decode_public_key(encoded_public)) == 65
    message = b"AEGIS P-256 agent signing test"
    signature = signer.sign(agent_id=agent_id, key_id=key_id, message=message)
    assert len(signature) == 64
    r = int.from_bytes(signature[:32], "big")
    scalar_s = int.from_bytes(signature[32:], "big")
    assert 1 <= r < ORDER
    assert 1 <= scalar_s <= ORDER // 2

    public_key = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(), _decode_public_key(encoded_public)
    )
    public_key.verify(
        utils.encode_dss_signature(r, scalar_s),
        message,
        ec.ECDSA(hashes.SHA256()),
    )


def test_p256_signer_rejects_tampered_message(monkeypatch):
    import aegis_cloud.agent_keystore as module

    backend = SecretServiceBackend()
    monkeypatch.setattr(module.keyring, "get_keyring", lambda: backend)
    signer = OSKeyringP256Signer()
    agent_id, key_id = uuid4(), uuid4()
    private_key = ec.generate_private_key(ec.SECP256R1())
    signer.import_private_key(
        agent_id=agent_id,
        key_id=key_id,
        private_key_b64url=_private_key_b64url(private_key),
    )
    signature = signer.sign(agent_id=agent_id, key_id=key_id, message=b"original")
    r = int.from_bytes(signature[:32], "big")
    scalar_s = int.from_bytes(signature[32:], "big")
    with pytest.raises(InvalidSignature):
        private_key.public_key().verify(
            utils.encode_dss_signature(r, scalar_s),
            b"tampered",
            ec.ECDSA(hashes.SHA256()),
        )


@pytest.mark.parametrize("raw", [b"\\x00" * 32, b"\\xff" * 32, b"short"])
def test_p256_signer_rejects_invalid_private_scalars(monkeypatch, raw):
    import aegis_cloud.agent_keystore as module

    backend = SecretServiceBackend()
    monkeypatch.setattr(module.keyring, "get_keyring", lambda: backend)
    signer = OSKeyringP256Signer()
    encoded = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    with pytest.raises(ValueError):
        signer.import_private_key(
            agent_id=uuid4(),
            key_id=uuid4(),
            private_key_b64url=encoded,
        )


def test_p256_signer_fails_closed_for_insecure_backend(monkeypatch):
    import aegis_cloud.agent_keystore as module

    monkeypatch.setattr(module.keyring, "get_keyring", lambda: InsecureBackend())
    with pytest.raises(SigningKeyStoreError, match="unsupported or insecure"):
        OSKeyringP256Signer()


def test_p256_signer_refuses_overwrite_and_deletes_key(monkeypatch):
    import aegis_cloud.agent_keystore as module

    backend = SecretServiceBackend()
    monkeypatch.setattr(module.keyring, "get_keyring", lambda: backend)
    signer = OSKeyringP256Signer()
    agent_id, key_id = uuid4(), uuid4()
    first_key = ec.generate_private_key(ec.SECP256R1())
    second_key = ec.generate_private_key(ec.SECP256R1())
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
    signer.delete_key(agent_id=agent_id, key_id=key_id)
    assert not backend.values
