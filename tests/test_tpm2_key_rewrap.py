from __future__ import annotations

from uuid import uuid4

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from aegis_cloud.models import Agent, Base, Organization
from aegis_cloud.tpm2_child_key import Tpm2P256ChildKeyReport
from aegis_cloud.tpm2_key_rewrap import rewrap_agent_key_blobs
from aegis_cloud.tpm2_key_store import (
    TpmAgentKey,
    TpmKeyBlobCipher,
    TpmKeyStoreError,
    load_active_wrapped_blob,
    persist_active_key,
    rotate_active_key,
)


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
    organization_id, agent_id = uuid4(), uuid4()
    session.add(Organization(id=organization_id, name="rewrap-org"))
    session.add(Agent(
        id=agent_id, organization_id=organization_id, name="rewrap-agent",
        token_hash=uuid4().hex + uuid4().hex,
    ))
    session.commit()
    return engine, session, organization_id, agent_id


def test_rewraps_active_and_retained_records_without_changing_tpm_identity():
    engine, session, organization_id, agent_id = _fixture()
    old_cipher = TpmKeyBlobCipher(b"A" * 32, key_id="kms-v1")
    new_cipher = TpmKeyBlobCipher(b"B" * 32, key_id="kms-v2")
    try:
        first = persist_active_key(
            session, organization_id=organization_id, agent_id=agent_id,
            report=_report(b"wrapped-v1"), cipher=old_cipher, parent_name=b"parent",
        )
        session.commit()
        second = rotate_active_key(
            session, organization_id=organization_id, agent_id=agent_id,
            report=_report(b"wrapped-v2"), cipher=old_cipher, parent_name=b"parent",
        )
        session.commit()

        original_identity = {
            record.id: (record.public_blob, record.tpm_name, record.tpm_parent_name)
            for record in (first, second)
        }
        count = rewrap_agent_key_blobs(
            session, organization_id=organization_id, agent_id=agent_id,
            old_keyring={"kms-v1": old_cipher}, new_cipher=new_cipher,
        )
        session.commit()

        assert count == 2
        records = session.execute(
            select(TpmAgentKey).where(TpmAgentKey.agent_id == agent_id)
        ).scalars().all()
        assert {record.encryption_key_id for record in records} == {"kms-v2"}
        for record in records:
            assert (
                record.public_blob, record.tpm_name, record.tpm_parent_name
            ) == original_identity[record.id]

        active, recovered = load_active_wrapped_blob(
            session, organization_id=organization_id, agent_id=agent_id,
            cipher=new_cipher,
        )
        assert active.id == second.id
        assert recovered == b"wrapped-v2"
        with pytest.raises(TpmKeyStoreError, match="different external"):
            load_active_wrapped_blob(
                session, organization_id=organization_id, agent_id=agent_id,
                cipher=old_cipher,
            )
    finally:
        session.close()
        Base.metadata.drop_all(engine)
        engine.dispose()


def test_rewrap_fails_closed_when_a_retained_key_is_unavailable():
    engine, session, organization_id, agent_id = _fixture()
    old_cipher = TpmKeyBlobCipher(b"A" * 32, key_id="kms-v1")
    new_cipher = TpmKeyBlobCipher(b"B" * 32, key_id="kms-v2")
    try:
        first = persist_active_key(
            session, organization_id=organization_id, agent_id=agent_id,
            report=_report(b"wrapped-v1"), cipher=old_cipher, parent_name=b"parent",
        )
        session.commit()
        original_ciphertext = first.encrypted_private_blob

        with pytest.raises(TpmKeyStoreError, match="unavailable"):
            rewrap_agent_key_blobs(
                session, organization_id=organization_id, agent_id=agent_id,
                old_keyring={"kms-v0": TpmKeyBlobCipher(b"Z" * 32, key_id="kms-v0")},\n                new_cipher=new_cipher,
            )
        session.rollback()
        session.refresh(first)
        assert first.encryption_key_id == "kms-v1"
        assert first.encrypted_private_blob == original_ciphertext
    finally:
        session.close()
        Base.metadata.drop_all(engine)
        engine.dispose()


def test_rewrap_is_scoped_to_the_requested_agent():
    engine, session, organization_id, agent_id = _fixture()
    old_cipher = TpmKeyBlobCipher(b"A" * 32, key_id="kms-v1")
    new_cipher = TpmKeyBlobCipher(b"B" * 32, key_id="kms-v2")
    other_agent_id = uuid4()
    try:
        session.add(Agent(
            id=other_agent_id, organization_id=organization_id, name="other-agent",
            token_hash=uuid4().hex + uuid4().hex,
        ))
        session.commit()
        target = persist_active_key(
            session, organization_id=organization_id, agent_id=agent_id,
            report=_report(b"target"), cipher=old_cipher, parent_name=b"parent",
        )
        other = persist_active_key(
            session, organization_id=organization_id, agent_id=other_agent_id,
            report=_report(b"other"), cipher=old_cipher, parent_name=b"parent",
        )
        session.commit()

        count = rewrap_agent_key_blobs(
            session, organization_id=organization_id, agent_id=agent_id,
            old_keyring={"kms-v1": old_cipher}, new_cipher=new_cipher,
        )
        session.commit()
        session.refresh(target)
        session.refresh(other)
        assert count == 1
        assert target.encryption_key_id == "kms-v2"
        assert other.encryption_key_id == "kms-v1"
    finally:
        session.close()
        Base.metadata.drop_all(engine)
        engine.dispose()
