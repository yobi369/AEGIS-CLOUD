from __future__ import annotations

from uuid import uuid4

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from aegis_cloud.models import Agent, Base, Organization
from aegis_cloud.tpm2_child_key import Tpm2P256ChildKeyReport
from aegis_cloud.tpm2_key_store import (
    TpmAgentKey,
    TpmKeyBlobCipher,
    TpmKeyStoreError,
    persist_active_key,
    revoke_active_key,
    rotate_active_key,
)
from aegis_cloud.tpm2_kms_envelope import TpmKmsEnvelopeCipher
from aegis_cloud.tpm2_legacy_migration import migrate_legacy_agent_tpm_blobs_to_kms


class FakeKms:
    def __init__(self) -> None:
        self.keys: dict[bytes, bytes] = {}
        self.wrap_calls = 0

    def wrap_data_key(self, key_id: str, plaintext_data_key: bytes) -> tuple[str, bytes]:
        self.wrap_calls += 1
        wrapped = b"fake-kms:" + plaintext_data_key
        self.keys[wrapped] = plaintext_data_key
        return key_id, wrapped

    def unwrap_data_key(self, key_id: str, wrapped_data_key: bytes) -> bytes:
        return self.keys[wrapped_data_key]


def _report(blob: bytes) -> Tpm2P256ChildKeyReport:
    return Tpm2P256ChildKeyReport(
        private_blob=blob, public_blob=b"public-" + blob,
        public_area=b"area-" + blob, name=b"name-" + blob,
        qualified_name=b"qualified-" + blob, object_attributes=1,
        public_key_x=b"X" * 32, public_key_y=b"Y" * 32,
    )


def _fixture():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    session = Session(engine)
    org_id, agent_id = uuid4(), uuid4()
    session.add(Organization(id=org_id, name="legacy-migration-org"))
    session.add(Agent(
        id=agent_id, organization_id=org_id, name="legacy-migration-agent",
        token_hash=uuid4().hex + uuid4().hex,
    ))
    session.commit()
    return engine, session, org_id, agent_id


def test_dry_run_authenticates_legacy_records_without_kms_calls_or_mutation():
    engine, session, org_id, agent_id = _fixture()
    old = TpmKeyBlobCipher(b"A" * 32, key_id="legacy-key-v1")
    kms = FakeKms()
    target = TpmKmsEnvelopeCipher(kms, key_id="aws-kms-key-arn-v1")
    try:
        record = persist_active_key(
            session, organization_id=org_id, agent_id=agent_id,
            report=_report(b"legacy-tpm-blob"), cipher=old, parent_name=b"parent",
        )
        session.commit()
        old_ciphertext = record.encrypted_private_blob

        report = migrate_legacy_agent_tpm_blobs_to_kms(
            session, organization_id=org_id, agent_id=agent_id,
            old_keyring={old.key_id: old}, kms_cipher=target, dry_run=True,
        )

        assert report.records_examined == 1
        assert report.records_migrated == 0
        assert report.dry_run is True
        assert kms.wrap_calls == 0
        assert record.encryption_key_id == old.key_id
        assert record.wrapped_data_key is None
        assert record.encrypted_private_blob == old_ciphertext
    finally:
        session.close()
        Base.metadata.drop_all(engine)
        engine.dispose()


def test_apply_migrates_active_superseded_and_revoked_records_to_kms():
    engine, session, org_id, agent_id = _fixture()
    old = TpmKeyBlobCipher(b"A" * 32, key_id="legacy-key-v1")
    kms = FakeKms()
    target = TpmKmsEnvelopeCipher(kms, key_id="aws-kms-key-arn-v1")
    try:
        first = persist_active_key(
            session, organization_id=org_id, agent_id=agent_id,
            report=_report(b"legacy-v1"), cipher=old, parent_name=b"parent",
        )
        session.commit()
        second = rotate_active_key(
            session, organization_id=org_id, agent_id=agent_id,
            report=_report(b"legacy-v2"), cipher=old, parent_name=b"parent",
        )
        session.commit()
        revoke_active_key(
            session, organization_id=org_id, agent_id=agent_id,
            reason="test retained revoked record",
        )
        session.commit()

        before = {
            row.id: (row.key_state, row.public_blob, row.tpm_name, row.tpm_parent_name)
            for row in session.execute(
                select(TpmAgentKey).where(TpmAgentKey.agent_id == agent_id)
            ).scalars()
        }

        report = migrate_legacy_agent_tpm_blobs_to_kms(
            session, organization_id=org_id, agent_id=agent_id,
            old_keyring={old.key_id: old}, kms_cipher=target, dry_run=False,
        )
        assert report.records_examined == 2
        assert report.records_migrated == 2
        assert report.dry_run is False

        for row in session.execute(
            select(TpmAgentKey).where(TpmAgentKey.agent_id == agent_id)
        ).scalars():
            assert row.encryption_key_id == target.key_id
            assert row.wrapped_data_key
            identity = (row.key_state, row.public_blob, row.tpm_name, row.tpm_parent_name)
            assert identity == before[row.id]
            dek = kms.unwrap_data_key(target.key_id, row.wrapped_data_key)
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            plaintext = AESGCM(dek).decrypt(
                row.blob_nonce, row.encrypted_private_blob,
                target._aad(org_id, agent_id, row.id, row.key_version),
            )
            assert plaintext in (b"legacy-v1", b"legacy-v2")

        session.commit()
        # Re-running is idempotent and does not call KMS again.
        wrap_count = kms.wrap_calls
        again = migrate_legacy_agent_tpm_blobs_to_kms(
            session, organization_id=org_id, agent_id=agent_id,
            old_keyring={old.key_id: old}, kms_cipher=target, dry_run=False,
        )
        assert again.records_migrated == 0
        assert kms.wrap_calls == wrap_count
        assert first.key_state == "superseded"
        assert second.key_state == "revoked"
    finally:
        session.close()
        Base.metadata.drop_all(engine)
        engine.dispose()


def test_migration_fails_closed_on_missing_legacy_key_or_mixed_envelope():
    engine, session, org_id, agent_id = _fixture()
    old = TpmKeyBlobCipher(b"A" * 32, key_id="legacy-key-v1")
    kms = FakeKms()
    target = TpmKmsEnvelopeCipher(kms, key_id="aws-kms-key-arn-v1")
    try:
        persist_active_key(
            session, organization_id=org_id, agent_id=agent_id,
            report=_report(b"legacy"), cipher=old, parent_name=b"parent",
        )
        session.commit()

        with pytest.raises(TpmKeyStoreError, match="unavailable"):
            migrate_legacy_agent_tpm_blobs_to_kms(
                session, organization_id=org_id, agent_id=agent_id,
                old_keyring={}, kms_cipher=target, dry_run=False,
            )
        session.rollback()

        row = session.execute(
            select(TpmAgentKey).where(TpmAgentKey.agent_id == agent_id)
        ).scalar_one()
        row.wrapped_data_key = b"unexpected-existing-envelope"
        session.commit()
        with pytest.raises(TpmKeyStoreError, match="Mixed or previously enveloped"):
            migrate_legacy_agent_tpm_blobs_to_kms(
                session, organization_id=org_id, agent_id=agent_id,
                old_keyring={old.key_id: old}, kms_cipher=target, dry_run=False,
            )
        session.rollback()
    finally:
        session.close()
        Base.metadata.drop_all(engine)
        engine.dispose()


def test_migration_is_tenant_scoped_and_requires_explicit_agent():
    engine, session, org_id, agent_id = _fixture()
    old = TpmKeyBlobCipher(b"A" * 32, key_id="legacy-key-v1")
    target = TpmKmsEnvelopeCipher(FakeKms(), key_id="aws-kms-key-arn-v1")
    try:
        with pytest.raises(TpmKeyStoreError, match="does not exist"):
            migrate_legacy_agent_tpm_blobs_to_kms(
                session, organization_id=uuid4(), agent_id=agent_id,
                old_keyring={old.key_id: old}, kms_cipher=target, dry_run=True,
            )
    finally:
        session.close()
        Base.metadata.drop_all(engine)
        engine.dispose()
