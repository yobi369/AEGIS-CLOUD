"""Controlled re-encryption of persisted TPM-wrapped blobs during KMS key rotation.

This changes only the application envelope. It never loads a blob into a TPM,
changes TPM object identity, or enables the TPM provider.
"""
from __future__ import annotations

from collections.abc import Mapping
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis_cloud.models import Agent\nfrom aegis_cloud.tpm2_key_store import (
    EncryptedBlob,
    TpmAgentKey,
    TpmKeyBlobCipher,
    TpmKeyStoreError,
)


def rewrap_agent_key_blobs(
    session: Session,
    *,
    organization_id,
    agent_id,
    old_keyring: Mapping[str, TpmKeyBlobCipher],
    new_cipher: TpmKeyBlobCipher,
) -> int:
    """Re-encrypt every retained blob for one agent under a new external key.

    The caller owns the transaction and must lock the owning Agent row first.
    All source keys are resolved and all blobs authenticated before any ORM row
    is changed. Commit only after the caller's surrounding operation succeeds;
    rollback on any failure. Superseded and revoked records are included so
    retiring an old KMS key does not strand retained encrypted history.
    """
    if not isinstance(old_keyring, Mapping) or not old_keyring:
        raise ValueError("A non-empty old-key resolver is required")
    if not isinstance(new_cipher, TpmKeyBlobCipher):
        raise TypeError("A validated target TPM blob cipher is required")
    for key_id, cipher in old_keyring.items():
        if not isinstance(key_id, str) or not isinstance(cipher, TpmKeyBlobCipher):
            raise ValueError("Old-key resolver entries must map key IDs to TPM blob ciphers")
        if key_id != cipher.key_id:
            raise ValueError("Old-key resolver ID does not match its cipher key ID")

    records = session.execute(
        select(TpmAgentKey)
        .where(
            TpmAgentKey.organization_id == organization_id,
            TpmAgentKey.agent_id == agent_id,
        )
        .order_by(TpmAgentKey.key_version.asc())
        .with_for_update()
    ).scalars().all()

    staged: list[tuple[TpmAgentKey, bytes, bytes]] = []
    for record in records:
        if record.encryption_key_id == new_cipher.key_id:
            continue
        old_cipher = old_keyring.get(record.encryption_key_id)
        if old_cipher is None:
            raise TpmKeyStoreError(
                f"External encryption key is unavailable for retained TPM record "
                f"version {record.key_version}"
            )
        source = EncryptedBlob(
            nonce=record.blob_nonce,
            ciphertext=record.encrypted_private_blob,
            key_id=record.encryption_key_id,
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
        staged.append((record, target.nonce, target.ciphertext))

    for record, nonce, ciphertext in staged:
        record.blob_nonce = nonce
        record.encrypted_private_blob = ciphertext
        record.encryption_key_id = new_cipher.key_id
    if staged:
        session.flush()
    return len(staged)
