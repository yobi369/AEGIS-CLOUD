"""Agent-side signing keys backed by supported operating-system keyrings."""

import base64
import binascii
from typing import Protocol
from uuid import UUID

import keyring
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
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



_P256_ORDER = int(
    "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16
)


class OSKeyringP256Signer:
    """Import and use P-256 keys from an OS key store with canonical P1363 signatures."""

    algorithm = "ecdsa-p256-sha256"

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
        if not encoded or len(encoded) > 64:
            raise ValueError("Invalid P-256 private-key encoding")
        try:
            raw = base64.b64decode(
                encoded + "=" * (-len(encoded) % 4),
                altchars=b"-_",
                validate=True,
            )
        except (ValueError, binascii.Error) as exc:
            raise ValueError("Invalid P-256 private-key encoding") from exc
        if len(raw) != 32 or base64.urlsafe_b64encode(raw).rstrip(b"=").decode() != encoded:
            raise ValueError("P-256 private keys must be canonical 32-byte Base64URL values")
        scalar = int.from_bytes(raw, "big")
        if not 1 <= scalar < _P256_ORDER:
            raise ValueError("P-256 private-key scalar is outside the valid range")
        return raw

    @staticmethod
    def _private_key(raw: bytes) -> ec.EllipticCurvePrivateKey:
        return ec.derive_private_key(int.from_bytes(raw, "big"), ec.SECP256R1())

    def import_private_key(
        self, *, agent_id: UUID, key_id: UUID, private_key_b64url: str
    ) -> None:
        """Import a 32-byte P-256 scalar into the OS key store and verify read-back."""
        raw_key = self._decode_private_key(private_key_b64url)
        self._private_key(raw_key)
        username = self._username(agent_id, key_id)
        try:
            existing = self._backend.get_password(self._service_name, username)
            if existing is not None:
                raise SigningKeyStoreError(
                    "A signing key already exists for this agent and key ID"
                )
            encoded_key = base64.urlsafe_b64encode(raw_key).decode("ascii").rstrip("=")
            self._backend.set_password(self._service_name, username, encoded_key)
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

    def public_key(self, *, agent_id: UUID, key_id: UUID) -> str:
        """Return the canonical Base64URL uncompressed SEC1 public point."""
        raw_key = self._read_private_key(agent_id=agent_id, key_id=key_id)
        public_bytes = self._private_key(raw_key).public_key().public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint,
        )
        return base64.urlsafe_b64encode(public_bytes).decode("ascii").rstrip("=")

    def _read_private_key(self, *, agent_id: UUID, key_id: UUID) -> bytes:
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
        try:
            return self._decode_private_key(encoded)
        except ValueError as exc:
            raise SigningKeyStoreError("The stored P-256 signing key is invalid") from exc

    def sign(self, *, agent_id: UUID, key_id: UUID, message: bytes) -> bytes:
        """Sign bytes as fixed-width IEEE P1363 r||s with low-S canonicality."""
        raw_key = self._read_private_key(agent_id=agent_id, key_id=key_id)
        private_key = self._private_key(raw_key)
        der_signature = private_key.sign(message, ec.ECDSA(hashes.SHA256()))
        r, scalar_s = utils.decode_dss_signature(der_signature)
        scalar_s = min(scalar_s, _P256_ORDER - scalar_s)
        return r.to_bytes(32, "big") + scalar_s.to_bytes(32, "big")

    def delete_key(self, *, agent_id: UUID, key_id: UUID) -> None:
        """Delete a retired P-256 key from the OS key store."""
        try:
            self._backend.delete_password(
                self._service_name, self._username(agent_id, key_id)
            )
        except Exception as exc:
            raise SigningKeyStoreError(
                "Unable to delete the signing key from the OS key store"
            ) from exc
