import base64

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

from aegis_cloud.security import _b64url_encode, _verify_registered_signature

ORDER = int("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)


def _p1363_signature(private_key, message):
    der = private_key.sign(message, ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(der)
    s = min(s, ORDER - s)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def test_p256_signature_verifies_with_registered_algorithm():
    private_key = ec.generate_private_key(ec.SECP256R1())
    public = private_key.public_key().public_bytes(
        encoding=__import__("cryptography").hazmat.primitives.serialization.Encoding.X962,
        format=__import__("cryptography").hazmat.primitives.serialization.PublicFormat.UncompressedPoint,
    )
    message = b"AEGIS-EVENT-V1\ninteroperability-test"
    signature = _p1363_signature(private_key, message)
    _verify_registered_signature("ecdsa-p256-sha256", _b64url_encode(public), signature, message)


def test_p256_rejects_tampered_message():
    private_key = ec.generate_private_key(ec.SECP256R1())
    public = private_key.public_key().public_bytes(
        encoding=__import__("cryptography").hazmat.primitives.serialization.Encoding.X962,
        format=__import__("cryptography").hazmat.primitives.serialization.PublicFormat.UncompressedPoint,
    )
    signature = _p1363_signature(private_key, b"original")
    with pytest.raises(InvalidSignature):
        _verify_registered_signature("ecdsa-p256-sha256", _b64url_encode(public), signature, b"tampered")


@pytest.mark.parametrize("signature", [b"\x00" * 64, b"\xff" * 64, b"short"])
def test_p256_rejects_invalid_signature_scalars_or_length(signature):
    private_key = ec.generate_private_key(ec.SECP256R1())
    public = private_key.public_key().public_bytes(
        encoding=__import__("cryptography").hazmat.primitives.serialization.Encoding.X962,
        format=__import__("cryptography").hazmat.primitives.serialization.PublicFormat.UncompressedPoint,
    )
    with pytest.raises(ValueError):
        _verify_registered_signature("ecdsa-p256-sha256", _b64url_encode(public), signature, b"message")


def test_p256_rejects_invalid_public_point():
    with pytest.raises(ValueError):
        _verify_registered_signature("ecdsa-p256-sha256", _b64url_encode(b"\x04" + b"\x00" * 64), b"\x01" * 64, b"message")


def test_unknown_algorithm_fails_closed():
    with pytest.raises(ValueError, match="unsupported"):
        _verify_registered_signature("ecdsa-p384-sha384", "not-used", b"", b"message")
