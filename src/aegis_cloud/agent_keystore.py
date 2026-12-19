"""Agent-side Ed25519 key storage backed by supported operating-system keyrings."""

import base64
import binascii
from typing import Protocol
from uuid import UUID

import keyring
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


class SigningKeyStoreError(RuntimeError):
    """Raised when a secure operating-system key store is unavailable."""


class SigningProvider(Protocol):
    """Minimal interface required by the signed telemetry client."""

    def sign(self, *, agent_id: UUID, key_id: UUID, message: bytes) -> bytes:
        """Sign a message with the private key identified by the agent and key."""


_SUPPORTED_BACKEND_MODULES = (
    "keyring.backends.SecretService",
    "keyring.backends.Windows",
    "keyring.backends.macOS",
)


def _is_supported_backend(backend: object) -> bool:
    """Accept only the maintained OS-native keyring backends."""
    module = type(backend).__module__
    priority = getattr(backend, "priority", 0)
    try:
        return priority > 0 and any(
            module == prefix or module.startswith(prefix + ".")
            for prefix in _SUPPORTED_BACKEND_MODULES
        )
    except (TypeError, ValueError):
        return False


class OSKeyringEd25519Signer:
    """Import and use Ed25519 keys without writing private material to disk."""

    def __init__(self, *, service_name: str = "aegis-cloud-agent") -> None:
        if not service_name or len(service_name) > 128:
            raise ValueError("service_name must contain 1–128 characters")
        try:
            backend = keyring.get_keyring()
        except Exception as exc:
            raise SigningKeyStoreError(
                "A supported operating-system key store is unavailable"
            ) from exc
        if not _is_supported_backend(backend):
            raise SigningKeyStoreError(
                "Refusing an unsupported or insecure keyring backend"
            )
        self._backend = backend
        self._service_name = service_name

    @staticmethod
    def _username(agent_id: UUID, key_id: UUID) -> str:
        return f"{agent_id}:{key_id}"

    @staticmethod
    def _decode_private_key(encoded: str) -> bytes:
        if not encoded or len(encoded) > 128:
            raise ValueError("Invalid Ed25519 private-key encoding")
        try:
            raw = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        except (ValueError, binascii.Error) as exc:
            raise ValueError("Invalid Ed25519 private-key encoding") from exc
        if len(raw) != 32:
            raise ValueError("Ed25519 private keys must be exactly 32 bytes")
        return raw

    def import_private_key(
        self, *, agent_id: UUID, key_id: UUID, private_key_b64url: str
    ) -> None:
        """Import a one-time provisioning secret into the OS key store."""
        raw_key = self._decode_private_key(private_key_b64url)
        Ed25519PrivateKey.from_private_bytes(raw_key)
        username = self._username(agent_id, key_id)
        try:
            existing = self._backend.get_password(self._service_name, username)
            if existing is not None:
                raise SigningKeyStoreError(
                    "A signing key already exists for this agent and key ID"
                )
            self._backend.set_password(
                self._service_name,
                username,
                base64.urlsafe_b64encode(raw_key).decode("ascii"),
            )
            stored = self._backend.get_password(self._service_name, username)
        except SigningKeyStoreError:
            raise
        except Exception as exc:
            raise SigningKeyStoreError(
                "Unable to store the signing key in the OS key store"
            ) from exc
        if stored is None:
            raise SigningKeyStoreError("The OS key store did not retain the signing key")
        if self._decode_private_key(stored.rstrip("=")) != raw_key:
            raise SigningKeyStoreError(
                "The OS key store failed signing-key read-back verification"
            )

    def sign(self, *, agent_id: UUID, key_id: UUID, message: bytes) -> bytes:
        """Sign bytes using a key retrieved only from the OS key store."""
        try:
            encoded = self._backend.get_password(
                self._service_name, self._username(agent_id, key_id)
            )
        except Exception as exc:
            raise SigningKeyStoreError(
                "Unable to access the signing key in the OS key store"
            ) from exc
        if encoded is None:
            raise SigningKeyStoreError("The requested signing key is not enrolled")
        raw_key = self._decode_private_key(encoded.rstrip("="))
        return Ed25519PrivateKey.from_private_bytes(raw_key).sign(message)

    def delete_key(self, *, agent_id: UUID, key_id: UUID) -> None:
        """Delete a retired signing key from the OS key store."""
        try:
            self._backend.delete_password(
                self._service_name, self._username(agent_id, key_id)
            )
        except Exception as exc:
            raise SigningKeyStoreError(
                "Unable to delete the signing key from the OS key store"
            ) from exc



class OSKeyringECDSAP256Signer:
    """Import and use ECDSA P-256 keys from a supported OS keyring."""

    def __init__(self, *, service_name: str = "aegis-cloud-agent") -> None:
        if not service_name or len(service_name) > 128:
            raise ValueError("service_name must contain 1–128 characters")
        try:
            backend = keyring.get_keyring()
        except Exception as exc:
            raise SigningKeyStoreError(
                "A supported operating-system key store is unavailable"
            ) from exc
        if not _is_supported_backend(backend):
            raise SigningKeyStoreError(
                "Refusing an unsupported or insecure keyring backend"
            )
        self._backend = backend
        self._service_name = service_name

    @staticmethod
    def _username(agent_id: UUID, key_id: UUID) -> str:
        return f"{agent_id}:{key_id}"

    @staticmethod
    def _decode_private_key(encoded: str) -> bytes:
        if not encoded or len(encoded) > 2048:
            raise ValueError("Invalid ECDSA private-key encoding")
        try:
            raw = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        except (ValueError, binascii.Error) as exc:
            raise ValueError("Invalid ECDSA private-key encoding") from exc
        if base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") != encoded.rstrip("="):
            raise ValueError("Non-canonical ECDSA private-key encoding")
        if not raw:
            raise ValueError("Invalid ECDSA private-key encoding")
        return raw

    @staticmethod
    def _load_private_key(raw: bytes):
        private_key = serialization.load_der_private_key(raw, password=None)
        if not isinstance(private_key, ec.EllipticCurvePrivateKey):
            raise ValueError("Private key is not an EC key")
        if not isinstance(private_key.curve, ec.SECP256R1):
            raise ValueError("Private key is not NIST P-256")
        return private_key

    def import_private_key(
        self, *, agent_id: UUID, key_id: UUID, private_key_b64url: str
    ) -> None:
        """Import a one-time PKCS#8 provisioning secret into the OS key store."""
        raw_key = self._decode_private_key(private_key_b64url)
        self._load_private_key(raw_key)
        username = self._username(agent_id, key_id)
        try:
            existing = self._backend.get_password(self._service_name, username)
            if existing is not None:
                raise SigningKeyStoreError(
                    "A signing key already exists for this agent and key ID"
                )
            stored_value = base64.urlsafe_b64encode(raw_key).decode("ascii").rstrip("=")
            self._backend.set_password(self._service_name, username, stored_value)
            stored = self._backend.get_password(self._service_name, username)
        except SigningKeyStoreError:
            raise
        except Exception as exc:
            raise SigningKeyStoreError(
                "Unable to store the signing key in the OS key store"
            ) from exc
        if stored is None or self._decode_private_key(stored) != raw_key:
            raise SigningKeyStoreError(
                "The OS key store failed signing-key read-back verification"
            )

    def sign(self, *, agent_id: UUID, key_id: UUID, message: bytes) -> bytes:
        """Sign bytes with the P-256 key retrieved from the OS key store."""
        try:
            encoded = self._backend.get_password(
                self._service_name, self._username(agent_id, key_id)
            )
        except Exception as exc:
            raise SigningKeyStoreError(
                "Unable to access the signing key in the OS key store"
            ) from exc
        if encoded is None:
            raise SigningKeyStoreError("The requested signing key is not enrolled")
        private_key = self._load_private_key(self._decode_private_key(encoded))
        return private_key.sign(message, ec.ECDSA(hashes.SHA256()))

    def delete_key(self, *, agent_id: UUID, key_id: UUID) -> None:
        """Delete a retired key from the OS key store."""
        try:
            self._backend.delete_password(
                self._service_name, self._username(agent_id, key_id)
            )
        except Exception as exc:
            raise SigningKeyStoreError(
                "Unable to delete the signing key from the OS key store"
            ) from exc
