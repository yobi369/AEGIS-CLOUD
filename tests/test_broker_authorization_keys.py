"""Tests for tenant-scoped broker authorization key lifecycle and verification."""

import base64
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from aegis_cloud.authorization import AuthorizationDenied
from aegis_cloud.host_broker_protocol import (
    Ed25519AuthorizationVerifier,
    TrustedAuthorizationKey,
)
from aegis_cloud.models import AuditRecord, Operator, Organization, OrganizationMembership
from aegis_cloud.security import AuthenticatedOperator
from aegis_cloud.sql_broker_authorization import (
    BrokerAuthorizationKeyError,
    SqlBrokerAuthorizationKeyStore,
    SqlEd25519AuthorizationVerifier,
)


def create_actor(session, role="admin"):
    organization = Organization(name=f"Key registry tenant {uuid4()}")
    operator = Operator(
        email=f"{uuid4()}@example.test",
        display_name="Key administrator",
        token_hash="f" * 64,
    )
    session.add_all([organization, operator])
    session.flush()
    session.add(
        OrganizationMembership(
            organization_id=organization.id,
            operator_id=operator.id,
            role=role,
            is_active=True,
        )
    )
    session.commit()
    return organization.id, AuthenticatedOperator(operator.id, organization.id, role)


def test_tenant_scoped_ed25519_key_verification_and_revocation(db_session):
    tenant_id, actor = create_actor(db_session)
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    now = datetime.now(UTC)
    store = SqlBrokerAuthorizationKeyStore(db_session)
    store.register(
        tenant_id=tenant_id,
        key_id="broker-key-2026-01",
        audience="aegis-host-broker",
        public_key=public_key,
        valid_from=now - timedelta(seconds=5),
        valid_until=now + timedelta(days=30),
        actor=actor,
    )
    db_session.commit()

    message = b"complete canonical broker request"
    signature = private_key.sign(message)
    encoded = base64.urlsafe_b64encode(signature).decode().rstrip("=")
    verifier = SqlEd25519AuthorizationVerifier(db_session)
    claims = {
        "tenant_id": tenant_id,
        "audience": "aegis-host-broker",
        "issued_at": now,
        "expires_at": now + timedelta(minutes=2),
    }
    assert verifier.verify(
        "broker-key-2026-01", message, encoded, **claims
    ) is True
    assert verifier.verify(
        "broker-key-2026-01",
        message,
        encoded,
        **{**claims, "tenant_id": uuid4()},
    ) is False
    assert verifier.verify(
        "broker-key-2026-01",
        message,
        encoded,
        **{**claims, "audience": "other-service"},
    ) is False
    assert verifier.verify(
        "broker-key-2026-01",
        message,
        encoded,
        **{**claims, "expires_at": now + timedelta(days=31)},
    ) is False

    assert verifier.verify(
        "broker-key-2026-01",
        message,
        encoded,
        **{**claims, "issued_at": now - timedelta(minutes=2)},
    ) is False

    assert store.revoke(
        tenant_id=tenant_id, key_id="broker-key-2026-01", actor=actor
    ) is True
    db_session.commit()
    assert verifier.verify(
        "broker-key-2026-01", message, encoded, **claims
    ) is False
    assert store.revoke(
        tenant_id=tenant_id, key_id="broker-key-2026-01", actor=actor
    ) is False

    actions = {
        row.action
        for row in db_session.query(AuditRecord).filter(
            AuditRecord.action.like("broker.authorization_key.%")
        )
    }
    assert actions == {
        "broker.authorization_key.registered",
        "broker.authorization_key.revoked",
    }


def test_key_registration_rejects_invalid_scope_lifetime_and_role(db_session):
    tenant_id, actor = create_actor(db_session)
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    now = datetime.now(UTC)
    store = SqlBrokerAuthorizationKeyStore(db_session)

    with pytest.raises(BrokerAuthorizationKeyError, match="32 bytes"):
        store.register(
            tenant_id=tenant_id,
            key_id="bad-key",
            audience="aegis-host-broker",
            public_key=b"short",
            valid_from=now,
            valid_until=now + timedelta(days=1),
            actor=actor,
        )

    with pytest.raises(BrokerAuthorizationKeyError, match="maximum lifetime"):
        store.register(
            tenant_id=tenant_id,
            key_id="long-key",
            audience="aegis-host-broker",
            public_key=public_key,
            valid_from=now,
            valid_until=now + timedelta(days=91),
            actor=actor,
        )

    with pytest.raises(BrokerAuthorizationKeyError, match="backdated"):
        store.register(
            tenant_id=tenant_id,
            key_id="backdated-key",
            audience="aegis-host-broker",
            public_key=public_key,
            valid_from=now - timedelta(minutes=1),
            valid_until=now + timedelta(days=1),
            actor=actor,
        )

    with pytest.raises(BrokerAuthorizationKeyError, match="tenant-scoped"):
        store.register(
            tenant_id=uuid4(),
            key_id="foreign-key",
            audience="aegis-host-broker",
            public_key=public_key,
            valid_from=now,
            valid_until=now + timedelta(days=1),
            actor=actor,
        )

    auditor = AuthenticatedOperator(actor.operator_id, tenant_id, "auditor")
    with pytest.raises(AuthorizationDenied):
        store.register(
            tenant_id=tenant_id,
            key_id="auditor-key",
            audience="aegis-host-broker",
            public_key=public_key,
            valid_from=now,
            valid_until=now + timedelta(days=1),
            actor=auditor,
        )


def test_static_ed25519_key_verifier_enforces_tenant_and_validity():
    tenant_id = uuid4()
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    now = datetime.now(UTC)
    message = b"request"
    signature = private_key.sign(message)
    import base64

    encoded = base64.urlsafe_b64encode(signature).decode().rstrip("=")
    verifier = Ed25519AuthorizationVerifier(
        {
            (tenant_id, "key"): TrustedAuthorizationKey(
                tenant_id=tenant_id,
                audience="aegis-host-broker",
                public_key=public_key,
                valid_from=now - timedelta(minutes=1),
                valid_until=now + timedelta(minutes=5),
            )
        }
    )
    assert verifier.verify(
        "key",
        message,
        encoded,
        tenant_id=tenant_id,
        audience="aegis-host-broker",
        issued_at=now,
        expires_at=now + timedelta(minutes=2),
    )
    assert not verifier.verify(
        "key",
        message,
        encoded,
        tenant_id=uuid4(),
        audience="aegis-host-broker",
        issued_at=now,
        expires_at=now + timedelta(minutes=2),
    )
