"""Explicit, transactional migration of legacy direct-key TPM blobs to KMS envelopes.

The caller supplies old direct-key ciphers and a target KMS envelope cipher.
This service processes one explicitly selected agent per transaction, includes
active/superseded/revoked records, never commits, and never retires old keys.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis_cloud.models import Agent
from aegis_cloud.tpm2_key_rewrap import rewrap_agent_key_blobs
from aegis_cloud.tpm2_key_store import EncryptedBlob, TpmAgentKey, TpmKeyStoreError


@dataclass(frozen=True)
class TpmLegacyMigrationReport:
    """Non-sensitive outcome summary for one agent migration transaction."""

    records_examined: int
    records_migrated: int
    dry_run: bool
    target_key_id: str


def migrate_legacy_agent_tpm_blobs_to_kms(
    session: Session,
    *,
    organization_id: UUID,
    agent_id: UUID,
    old_keyring: Mapping[str, object],
    kms_cipher: object,
    dry_run: bool = True,
) -> TpmLegacyMigrationReport:
    """Preflight or migrate all legacy direct-key blobs for one explicit agent.

    Dry-run authenticates each legacy ciphertext but performs no KMS calls and
    changes no ORM rows. Apply mode re-encrypts through the KMS envelope cipher.
    The caller owns the database transaction: commit only after reviewing the
    returned count; rollback on every exception. Never run this across all
    tenants implicitly or retire old keys/backups as part of this operation.
    """
    if not isinstance(dry_run, bool):
        raise TypeError("dry_run must be an explicit boolean")
    if not isinstance(old_keyring, Mapping):
        raise TypeError("Legacy key resolver must be a mapping")
    if not callable(getattr(kms_cipher, "encrypt", None)) or not isinstance(
        getattr(kms_cipher, "key_id", None), str
    ):
        raise TypeError("A target KMS envelope cipher is required")
    if not kms_cipher.key_id.strip() or len(kms_cipher.key_id) > 128:
        raise ValueError("Target KMS key identifier is invalid")
    for key_id, cipher in old_keyring.items():
        if not isinstance(key_id, str) or not callable(getattr(cipher, "decrypt", None)):
            raise ValueError("Legacy key resolver entries must map IDs to decrypt-capable ciphers")
        if key_id != getattr(cipher, "key_id", None):
            raise ValueError("Legacy key resolver ID does not match its cipher key ID")
        if key_id == kms_cipher.key_id:
            raise ValueError("Target KMS key ID must not be present in the legacy keyring")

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

    legacy_records: list[TpmAgentKey] = []
    for record in records:
        if record.encryption_key_id == kms_cipher.key_id:
            if not isinstance(record.wrapped_data_key, bytes) or not record.wrapped_data_key:
                raise TpmKeyStoreError(
                    "Record already names the target KMS key but has no wrapped DEK"
                )
            continue
        if record.wrapped_data_key is not None:
            raise TpmKeyStoreError(
                "Mixed or previously enveloped record cannot be treated as legacy direct-key data"
            )
        old_cipher = old_keyring.get(record.encryption_key_id)
        if old_cipher is None:
            raise TpmKeyStoreError(
                "Legacy encryption key is unavailable for retained TPM record "
                f"version {record.key_version}"
            )
        source = EncryptedBlob(
            nonce=record.blob_nonce,
            ciphertext=record.encrypted_private_blob,
            key_id=record.encryption_key_id,
            wrapped_data_key=None,
        )
        plaintext = old_cipher.decrypt(
            source,
            organization_id=record.organization_id,
            agent_id=record.agent_id,
            key_id=record.id,
            version=record.key_version,
        )
        if not isinstance(plaintext, bytes) or not plaintext:
            raise TpmKeyStoreError("Legacy cipher returned an invalid TPM blob")
        legacy_records.append(record)

    if dry_run or not legacy_records:
        return TpmLegacyMigrationReport(
            records_examined=len(records),
            records_migrated=0,
            dry_run=dry_run,
            target_key_id=kms_cipher.key_id,
        )

    migrated = rewrap_agent_key_blobs(
        session,
        organization_id=organization_id,
        agent_id=agent_id,
        old_keyring=old_keyring,
        new_cipher=kms_cipher,
    )
    if migrated != len(legacy_records):
        raise TpmKeyStoreError("Migration count changed during the locked transaction")
    for record in records:
        if record.encryption_key_id != kms_cipher.key_id:
            raise TpmKeyStoreError("A retained TPM record was not migrated to the target KMS key")
        if not isinstance(record.wrapped_data_key, bytes) or not record.wrapped_data_key:
            raise TpmKeyStoreError("KMS migration did not persist a wrapped DEK for every record")

    return TpmLegacyMigrationReport(
        records_examined=len(records),
        records_migrated=migrated,
        dry_run=False,
        target_key_id=kms_cipher.key_id,
    )
