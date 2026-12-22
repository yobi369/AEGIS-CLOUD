from __future__ import annotations

from uuid import uuid4

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from aegis_cloud.models import Agent, Organization
from aegis_cloud.tpm2_child_key import Tpm2P256ChildKeyReport
from aegis_cloud.models import Base
from aegis_cloud.tpm2_key_store import (
    TpmKeyBlobCipher,
    TpmKeyStoreError,
    TpmAgentKey,
    load_active_wrapped_blob,
    persist_active_key,
    revoke_active_key,
    rotate_active_key,
)


def _fixture():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    session = Session(engine)
    org_id, agent_id = uuid4(), uuid4()
    session.add(Organization(id=org_id, name="test-org"))
    session.add(Agent(
        id=agent_id, organization_id=org_id, name="test-agent",
        token_hash=uuid4().hex + uuid4().hex,
    ))
    session.commit()
    cipher = TpmKeyBlobCipher(b"K" * 32, key_id="test-kms-v1")
    return engine, session, org_id, agent_id, cipher


def _report(blob: bytes) -> Tpm2P256ChildKeyReport:
    return Tpm2P256ChildKeyReport(
        private_blob=blob, public_blob=b"public-" + blob,
        public_area=b"area-" + blob, name=b"name-" + blob,
        qualified_name=b"qualified-" + blob, object_attributes=1,
        public_key_x=b"X" * 32, public_key_y=b"Y" * 32,
    )


def test_persist_load_rotate_and_revoke_tpm_key_lifecycle():
    engine, session, org_id, agent_id, cipher = _fixture()
    try:
        first = persist_active_key(
            session, organization_id=org_id, agent_id=agent_id,
            report=_report(b"wrapped-v1"), cipher=cipher, parent_name=b"parent-name",
        )
        session.commit()
        assert first.encrypted_private_blob != b"wrapped-v1"
        _, recovered = load_active_wrapped_blob(
            session, organization_id=org_id, agent_id=agent_id, cipher=cipher,
        )
        assert recovered == b"wrapped-v1"

        with pytest.raises(TpmKeyStoreError, match="already has an active"):
            persist_active_key(
                session, organization_id=org_id, agent_id=agent_id,
                report=_report(b"duplicate"), cipher=cipher, parent_name=b"parent-name",
            )
        session.rollback()

        replacement = rotate_active_key(
            session, organization_id=org_id, agent_id=agent_id,
            report=_report(b"wrapped-v2"), cipher=cipher, parent_name=b"parent-name",
        )
        session.commit()
        assert replacement.key_version == 2
        assert session.get(TpmAgentKey, first.id).key_state == "superseded"
        _, recovered_v2 = load_active_wrapped_blob(
            session, organization_id=org_id, agent_id=agent_id, cipher=cipher,
        )
        assert recovered_v2 == b"wrapped-v2"

        revoked = revoke_active_key(
            session, organization_id=org_id, agent_id=agent_id,
            reason="operator initiated rotation test",
        )
        session.commit()
        assert revoked.key_state == "revoked"
        assert revoked.revoked_at is not None
        assert revoked.revocation_reason == "operator initiated rotation test"
        assert session.execute(select(TpmAgentKey).where(
            TpmAgentKey.organization_id == org_id,
            TpmAgentKey.agent_id == agent_id,
            TpmAgentKey.key_state == "active",
        )).scalar_one_or_none() is None
    finally:
        session.close()
        Base.metadata.drop_all(engine)
        engine.dispose()


def test_persist_requires_verified_parent_name():
    engine, session, org_id, agent_id, cipher = _fixture()
    try:
        with pytest.raises(ValueError, match="parent Name"):
            persist_active_key(
                session, organization_id=org_id, agent_id=agent_id,
                report=_report(b"wrapped"), cipher=cipher, parent_name=b"",
            )
    finally:
        session.close()
        Base.metadata.drop_all(engine)
        engine.dispose()
