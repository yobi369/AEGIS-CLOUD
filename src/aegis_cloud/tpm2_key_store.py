"""Encrypted persistence and lifecycle controls for TPM-wrapped agent keys.

The encryption key is supplied by an external secret manager/KMS at runtime.
This module never generates, stores, logs, or falls back to a local master key.
"""
from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    LargeBinary,
    String,
    Uuid,
    select,
    text,
)
from sqlalchemy.orm import Mapped, Session, mapped_column

from aegis_cloud.models import Base


class TpmKeyStoreError(RuntimeError):
    """Raised when protected TPM key persistence or lifecycle validation fails."""


@dataclass(frozen=True)
class EncryptedBlob:
    nonce: bytes
    ciphertext: bytes
    key_id: str
    wrapped_data_key: bytes | None = None


class TpmKeyBlobCipher:
    """AES-256-GCM envelope for TPM-wrapped blobs using an externally managed key."""

    def __init__(self, key: bytes, *, key_id: str) -> None:
        if not isinstance(key, bytes) or len(key) != 32:
            raise ValueError("TPM blob encryption requires an externally managed 32-byte key")
        if not isinstance(key_id, str) or not key_id.strip() or len(key_id) > 128:
            raise ValueError("A non-empty external encryption key identifier is required")
        self._aead = AESGCM(key)
        self.key_id = key_id

    @classmethod
    def from_environment(cls) -> TpmKeyBlobCipher:
        """Load a base64url/hex-free raw key encoded as canonical base64 from environment."""
        import base64

        encoded = os.environ.get("AEGIS_TPM_BLOB_ENCRYPTION_KEY")
        key_id = os.environ.get("AEGIS_TPM_BLOB_ENCRYPTION_KEY_ID")
        if not encoded or not key_id:
            raise TpmKeyStoreError(
                "External TPM blob encryption key and key ID must be configured"
            )
        try:
            key = base64.b64decode(encoded, validate=True)
        except (ValueError, TypeError) as exc:
            raise TpmKeyStoreError("TPM blob encryption key is not valid base64") from exc
        return cls(key, key_id=key_id)

    @staticmethod
    def _aad(organization_id: UUID, agent_id: UUID, key_id: UUID, version: int) -> bytes:
        return (
            f"aegis-tpm-child-key:v1:{organization_id}:{agent_id}:{key_id}:{version}"
        ).encode("ascii")

    def encrypt(
        self, plaintext: bytes, *, organization_id: UUID, agent_id: UUID,
        key_id: UUID, version: int,
    ) -> EncryptedBlob:
        if not isinstance(plaintext, bytes) or not plaintext:
            raise ValueError("TPM-wrapped private blob must be non-empty bytes")
        nonce = os.urandom(12)
        ciphertext = self._aead.encrypt(
            nonce, plaintext, self._aad(organization_id, agent_id, key_id, version)
        )
        return EncryptedBlob(nonce=nonce, ciphertext=ciphertext, key_id=self.key_id)

    def decrypt(
        self, blob: EncryptedBlob, *, organization_id: UUID, agent_id: UUID,
        key_id: UUID, version: int,
    ) -> bytes:
        if blob.key_id != self.key_id:
            raise TpmKeyStoreError("Stored blob requires a different external encryption key")
        try:
            return self._aead.decrypt(
                blob.nonce, blob.ciphertext,
                self._aad(organization_id, agent_id, key_id, version),
            )
        except Exception as exc:
            raise TpmKeyStoreError("TPM wrapped-blob integrity/authentication failed") from exc


class TpmAgentKey(Base):
    """Tenant- and agent-bound encrypted TPM object blob plus lifecycle metadata."""

    __tablename__ = "tpm_agent_keys"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "agent_id"],
            ["agents.organization_id", "agents.id"],
            ondelete="CASCADE",
            name="fk_tpm_agent_key_agent_tenant",
        ),
        CheckConstraint("key_state IN ('active', 'superseded', 'revoked')",
                        name="ck_tpm_agent_key_state"),
        CheckConstraint("key_version >= 1", name="ck_tpm_agent_key_version"),
        Index(
            "uq_tpm_agent_keys_one_active",
            "organization_id",
            "agent_id",
            unique=True,
            postgresql_where=text("key_state = 'active'"),
            sqlite_where=text("key_state = 'active'"),
        ),
        Index(
            "ix_tpm_agent_keys_agent_created",
            "organization_id",
            "agent_id",
            "created_at",
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    agent_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    key_version: Mapped[int] = mapped_column(nullable=False)
    key_state: Mapped[str] = mapped_column(String(16), nullable=False, default="active")
    encryption_key_id: Mapped[str] = mapped_column(String(128), nullable=False)
    blob_nonce: Mapped[bytes] = mapped_column(LargeBinary(12), nullable=False)
    encrypted_private_blob: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    wrapped_data_key: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    public_blob: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    public_key_x: Mapped[bytes] = mapped_column(LargeBinary(32), nullable=False)
    public_key_y: Mapped[bytes] = mapped_column(LargeBinary(32), nullable=False)
    tpm_name: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    tpm_parent_name: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    public_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revocation_reason: Mapped[str | None] = mapped_column(String(500), nullable=True)


def persist_active_key(
    session: Session, *, organization_id: UUID, agent_id: UUID, report: object,
    cipher: TpmKeyBlobCipher, parent_name: bytes,
) -> TpmAgentKey:
    """Persist one active TPM key; caller owns transaction and agent row lock."""
    from aegis_cloud.tpm2_child_key import Tpm2P256ChildKeyReport

    if not isinstance(report, Tpm2P256ChildKeyReport) or report.provider_usable:
        raise TpmKeyStoreError("Only validated, non-activated TPM child-key reports can be stored")
    if not isinstance(parent_name, bytes) or not parent_name:
        raise ValueError("A verified TPM parent Name is required")
    existing = session.execute(
        select(TpmAgentKey).where(
            TpmAgentKey.organization_id == organization_id,
            TpmAgentKey.agent_id == agent_id,
            TpmAgentKey.key_state == "active",
        ).with_for_update()
    ).scalar_one_or_none()
    if existing is not None:
        raise TpmKeyStoreError("Agent already has an active TPM key; use explicit rotation")
    version = session.execute(
        select(TpmAgentKey.key_version).where(
            TpmAgentKey.organization_id == organization_id,
            TpmAgentKey.agent_id == agent_id,
        ).order_by(TpmAgentKey.key_version.desc()).limit(1)
    ).scalar_one_or_none()
    key_version = (version or 0) + 1
    record_id = uuid4()
    encrypted = cipher.encrypt(
        report.private_blob, organization_id=organization_id, agent_id=agent_id,
        key_id=record_id, version=key_version,
    )
    public_fingerprint = hashlib.sha256(report.public_blob).hexdigest()
    record = TpmAgentKey(
        id=record_id, organization_id=organization_id, agent_id=agent_id,
        key_version=key_version, key_state="active",
        encryption_key_id=encrypted.key_id, blob_nonce=encrypted.nonce,
        encrypted_private_blob=encrypted.ciphertext,
        wrapped_data_key=encrypted.wrapped_data_key, public_blob=report.public_blob,
        public_key_x=report.public_key_x, public_key_y=report.public_key_y,
        tpm_name=report.name, tpm_parent_name=parent_name,
        public_fingerprint=public_fingerprint,
    )
    session.add(record)
    session.flush()
    return record


def load_active_wrapped_blob(
    session: Session, *, organization_id: UUID, agent_id: UUID,
    cipher: TpmKeyBlobCipher,
) -> tuple[TpmAgentKey, bytes]:
    """Decrypt only the selected active record; caller must re-load it into its TPM."""
    record = session.execute(
        select(TpmAgentKey).where(
            TpmAgentKey.organization_id == organization_id,
            TpmAgentKey.agent_id == agent_id,
            TpmAgentKey.key_state == "active",
        ).with_for_update(read=True)
    ).scalar_one_or_none()
    if record is None:
        raise TpmKeyStoreError("No active TPM key exists for this agent")
    blob = EncryptedBlob(
        record.blob_nonce, record.encrypted_private_blob, record.encryption_key_id,
        record.wrapped_data_key,
    )
    plaintext = cipher.decrypt(
        blob, organization_id=organization_id, agent_id=agent_id,
        key_id=record.id, version=record.key_version,
    )
    return record, plaintext


def revoke_active_key(
    session: Session, *, organization_id: UUID, agent_id: UUID, reason: str,
) -> TpmAgentKey:
    """Revoke the active key without deleting forensic metadata or encrypted blob."""
    normalized = reason.strip() if isinstance(reason, str) else ""
    if not normalized or len(normalized) > 500:
        raise ValueError("A revocation reason of 1-500 characters is required")
    record = session.execute(
        select(TpmAgentKey).where(
            TpmAgentKey.organization_id == organization_id,
            TpmAgentKey.agent_id == agent_id,
            TpmAgentKey.key_state == "active",
        ).with_for_update()
    ).scalar_one_or_none()
    if record is None:
        raise TpmKeyStoreError("No active TPM key exists for this agent")
    record.key_state = "revoked"
    record.revoked_at = datetime.now(UTC)
    record.revocation_reason = normalized
    session.flush()
    return record


def rotate_active_key(
    session: Session, *, organization_id: UUID, agent_id: UUID, report: object,
    cipher: TpmKeyBlobCipher, parent_name: bytes,
) -> TpmAgentKey:
    """Atomically supersede the current active key with a validated replacement.

    The caller must lock the owning Agent row and commit/rollback this transaction.
    The previous encrypted blob is retained as superseded metadata.
    """
    from aegis_cloud.tpm2_child_key import Tpm2P256ChildKeyReport

    if not isinstance(report, Tpm2P256ChildKeyReport) or report.provider_usable:
        raise TpmKeyStoreError("Only validated, non-activated TPM child-key reports can rotate")
    if not isinstance(parent_name, bytes) or not parent_name:
        raise ValueError("A verified TPM parent Name is required")
    current = session.execute(
        select(TpmAgentKey).where(
            TpmAgentKey.organization_id == organization_id,
            TpmAgentKey.agent_id == agent_id,
            TpmAgentKey.key_state == "active",
        ).with_for_update()
    ).scalar_one_or_none()
    if current is None:
        raise TpmKeyStoreError("Rotation requires an existing active TPM key")
    latest_version = session.execute(
        select(TpmAgentKey.key_version).where(
            TpmAgentKey.organization_id == organization_id,
            TpmAgentKey.agent_id == agent_id,
        ).order_by(TpmAgentKey.key_version.desc()).limit(1)
    ).scalar_one()
    next_version = latest_version + 1
    new_id = uuid4()
    encrypted = cipher.encrypt(
        report.private_blob, organization_id=organization_id, agent_id=agent_id,
        key_id=new_id, version=next_version,
    )
    replacement = TpmAgentKey(
        id=new_id, organization_id=organization_id, agent_id=agent_id,
        key_version=next_version, key_state="active",
        encryption_key_id=encrypted.key_id, blob_nonce=encrypted.nonce,
        encrypted_private_blob=encrypted.ciphertext,\n        wrapped_data_key=encrypted.wrapped_data_key, public_blob=report.public_blob,
        public_key_x=report.public_key_x, public_key_y=report.public_key_y,
        tpm_name=report.name, tpm_parent_name=parent_name,
        public_fingerprint=hashlib.sha256(report.public_blob).hexdigest(),
    )
    current.key_state = "superseded"
    session.add(replacement)
    session.flush()
    return replacement
