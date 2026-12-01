"""Ed25519 signing through systemd-provided runtime credentials.

Private key bytes are never accepted from application configuration or environment
variables. Provision each key as a systemd credential and pin key IDs to credential
filenames in deployment configuration. This adapter is a local custody mechanism;
it is not a remote KMS, HSM, or TPM.
"""
from __future__ import annotations

import os
import re
import stat
from collections.abc import Mapping
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from aegis_cloud.broker_recovery_inventory_attestation import (
    BrokerRecoveryAttestationError,
)

_CREDENTIAL_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_ED25519_PRIVATE_KEY_BYTES = 32


class SystemdCredentialEd25519Signer:
    """Sign recovery inventory payloads using read-only systemd credentials."""

    def __init__(
        self,
        *,
        credential_directory: Path,
        key_credentials: Mapping[str, str],
        expected_owner_uid: int | None = None,
    ) -> None:
        if not credential_directory.is_absolute():
            raise ValueError("systemd credential directory must be an absolute path")
        if not key_credentials:
            raise ValueError("at least one observer key credential must be configured")
        if expected_owner_uid is not None and (
            isinstance(expected_owner_uid, bool)
            or not isinstance(expected_owner_uid, int)
            or expected_owner_uid < 0
        ):
            raise ValueError("expected owner UID must be a non-negative integer")

        validated: dict[str, str] = {}
        for key_id, credential_name in key_credentials.items():
            if not isinstance(key_id, str) or not key_id or len(key_id) > 120:
                raise ValueError("observer key ID is invalid")
            if (
                not isinstance(credential_name, str)
                or _CREDENTIAL_NAME.fullmatch(credential_name) is None
            ):
                raise ValueError("systemd credential name is invalid")
            validated[key_id] = credential_name

        self._directory = credential_directory
        self._key_credentials = validated
        self._owner_uid = (
            os.geteuid() if expected_owner_uid is None else expected_owner_uid
        )

    def sign(self, *, key_id: str, payload: bytes) -> bytes:
        """Sign canonical bytes with the exact key mapped to the supplied ID."""
        if not isinstance(payload, bytes) or not payload:
            raise BrokerRecoveryAttestationError(
                "recovery signing payload must be non-empty bytes"
            )
        credential_name = self._key_credentials.get(key_id)
        if credential_name is None:
            raise BrokerRecoveryAttestationError(
                "recovery observer signing key is not provisioned"
            )

        directory_fd = None
        credential_fd = None
        secret = bytearray()
        try:
            directory_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            directory_flags |= getattr(os, "O_CLOEXEC", 0)
            directory_flags |= getattr(os, "O_NOFOLLOW", 0)
            directory_fd = os.open(self._directory, directory_flags)
            directory_stat = os.fstat(directory_fd)
            if (
                not stat.S_ISDIR(directory_stat.st_mode)
                or directory_stat.st_uid != self._owner_uid
                or directory_stat.st_mode & 0o077
                or directory_stat.st_mode & 0o022
            ):
                raise BrokerRecoveryAttestationError(
                    "systemd credential directory ownership or permissions are unsafe"
                )

            credential_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
            credential_flags |= getattr(os, "O_NOFOLLOW", 0)
            credential_fd = os.open(
                credential_name, credential_flags, dir_fd=directory_fd
            )
            metadata = os.fstat(credential_fd)
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_uid != self._owner_uid
                or metadata.st_mode & 0o077
                or metadata.st_mode & 0o222
                or metadata.st_size != _ED25519_PRIVATE_KEY_BYTES
            ):
                raise BrokerRecoveryAttestationError(
                    "systemd observer credential must be a protected 32-byte regular file"
                )

            while len(secret) < _ED25519_PRIVATE_KEY_BYTES + 1:
                chunk = os.read(
                    credential_fd, _ED25519_PRIVATE_KEY_BYTES + 1 - len(secret)
                )
                if not chunk:
                    break
                secret.extend(chunk)
            if len(secret) != _ED25519_PRIVATE_KEY_BYTES:
                raise BrokerRecoveryAttestationError(
                    "systemd observer credential has an invalid key length"
                )
            private_key = Ed25519PrivateKey.from_private_bytes(bytes(secret))
            return private_key.sign(payload)
        except BrokerRecoveryAttestationError:
            raise
        except OSError as exc:
            raise BrokerRecoveryAttestationError(
                "systemd observer signing credential is unavailable or unsafe"
            ) from exc
        except ValueError as exc:
            raise BrokerRecoveryAttestationError(
                "systemd observer signing credential is malformed"
            ) from exc
        finally:
            for index in range(len(secret)):
                secret[index] = 0
            if credential_fd is not None:
                os.close(credential_fd)
            if directory_fd is not None:
                os.close(directory_fd)
