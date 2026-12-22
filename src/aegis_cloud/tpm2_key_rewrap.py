"""Controlled re-encryption of persisted TPM-wrapped blobs during KMS key rotation.

This changes only the application envelope. It never loads a blob into a TPM,
changes TPM object identity, or enables the TPM provider.
"""
from __future__ import annotations

from collections.abc import Mapping
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis_cloud.models import Agent
from aegis_cloud.tpm2_key_store import (
    EncryptedBlob,
    TpmAgentKey,
    TpmKeyStoreError,
)


def rewrap_agent_key_blobs(
    session: Session,
    *,
    organization_id: UUID,
    agent_id: UUID,
    old_keyring: Mapping[str, TpmKeyBlobCipher],
    new_cipher: TpmKeyBlobCipher,
) -> int:
    """Re-encrypt every retained blob for one agent under a new external key.

    The function locks the owning Agent row and all retained TPM key rows.
    All source keys are resolved and all blobs authenticated before any ORM row
    is changed. The caller owns the transaction and must roll back on failure.
    Superseded and revoked records are included so retiring an old KMS key does
    not strand retained encrypted history.
    """
    if not isinstance(old_keyring, Mapping):
        raise TypeError("Old-key resolver must be a mapping")
    if not callable(getattr(new_cipher, "encrypt", None)) or not isinstance(
        getattr(new_cipher, "key_id", None), str
    ):
        raise TypeError("A validated target TPM blob cipher is required")
    for key_id, cipher in old_keyring.items():
        if not isinstance(key_id, str) or not callable(getattr(cipher, "decrypt", None)):
            raise ValueError("Old-key resolver entries must map key IDs to TPM blob ciphers")
        if key_id != cipher.key_id:
            raise ValueError("Old-key resolver ID does not match its cipher key ID")
    if new_cipher.key_id in old_keyring:
        raise ValueError("Target encryption key ID must be a new immutable key version")

    owner = session.execute(
        select(Agent.id).where(
            Agent.organization_id == organization_id,
            Agent.id == agent_id,
        ).with_for_update()
    ).scalar_one_or_none()
    if owner is None:
        raise TpmKeyStoreError("Agent does not exist in the requested organization")

    records = session.execute(
        select(TpmAgentKey)
        .where(
            TpmAgentKey.organization_id == organization_id,
            TpmAgentKey.agent_id == agent_id,
        )
        .order_by(TpmAgentKey.key_version.asc())
        .with_for_update()
    ).scalars().all()

    staged: list[tuple[TpmAgentKey, bytes, bytes, bytes | None]] = []
    for record in records:
        if record.encryption_key_id == new_cipher.key_id:
            continue
        old_cipher = old_keyring.get(record.encryption_key_id)
        if old_cipher is None:
            raise TpmKeyStoreError(
                "External encryption key is unavailable for retained TPM record "
                f"version {record.key_version}"
            )
        source = EncryptedBlob(
            nonce=record.blob_nonce,
            ciphertext=record.encrypted_private_blob,
            key_id=record.encryption_key_id,
            wrapped_data_key=record.wrapped_data_key,
        )
        plaintext = old_cipher.decrypt(
            source,
            organization_id=record.organization_id,
            agent_id=record.agent_id,
            key_id=record.id,
            version=record.key_version,
        )
        target = new_cipher.encrypt(
            plaintext,
            organization_id=record.organization_id,
            agent_id=record.agent_id,
            key_id=record.id,
            version=record.key_version,
        )
        staged.append((record, target.nonce, target.ciphertext, target.wrapped_data_key))

    for record, nonce, ciphertext, wrapped_data_key in staged:
        record.blob_nonce = nonce
        record.encrypted_private_blob = ciphertext
        record.encryption_key_id = new_cipher.key_id
        record.wrapped_data_key = wrapped_data_key
    if staged:
        session.flush()
    return len(staged)
