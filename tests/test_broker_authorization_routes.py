"""HTTP authorization tests for broker public-key administration routes."""

import base64
import os
import secrets
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from aegis_cloud.broker_authorization_api import canonical_key_registration_proof_payload
from aegis_cloud.broker_authorization_key_model import BrokerAuthorizationKey
from aegis_cloud.config import Settings
from aegis_cloud.main import create_app
from aegis_cloud.models import (
    AuditRecord,
    Base,
    Operator,
    Organization,
    OrganizationMembership,
)
from aegis_cloud.security import hash_token


@pytest.fixture
def broker_key_api_environment():
    database_url = os.environ.get("AEGIS_TEST_DATABASE_URL", "sqlite://")
    app = create_app(Settings(environment="test", database_url=database_url))
    Base.metadata.drop_all(app.state.engine)
    Base.metadata.create_all(app.state.engine)
    factory = sessionmaker(bind=app.state.engine, expire_on_commit=False)

    with factory() as session:
        org_one = Organization(name="Broker Key API Tenant One")
        org_two = Organization(name="Broker Key API Tenant Two")
        admin_token = secrets.token_urlsafe(32)
        auditor_token = secrets.token_urlsafe(32)
        admin = Operator(
            email="broker-key-admin@example.test",
            display_name="Broker Key Admin",
            token_hash=hash_token(admin_token),
        )
        auditor = Operator(
            email="broker-key-auditor@example.test",
            display_name="Broker Key Auditor",
            token_hash=hash_token(auditor_token),
        )
        session.add_all([org_one, org_two, admin, auditor])
        session.flush()
        session.add_all(
            [
                OrganizationMembership(
                    organization_id=org_one.id,
                    operator_id=admin.id,
                    role="admin",
                    is_active=True,
                ),
                OrganizationMembership(
                    organization_id=org_one.id,
                    operator_id=auditor.id,
                    role="auditor",
                    is_active=True,
                ),
            ]
        )
        session.commit()
        values = {
            "org_one_id": org_one.id,
            "org_two_id": org_two.id,
            "admin_id": admin.id,
            "admin_token": admin_token,
            "auditor_token": auditor_token,
        }

    try:
        yield TestClient(app), factory, values
    finally:
        Base.metadata.drop_all(app.state.engine)
        app.state.engine.dispose()


def headers(token, organization_id):
    return {
        "Authorization": f"Bearer {token}",
        "X-AEGIS-Organization": str(organization_id),
    }


def key_payload(tenant_id, key_id="api-key-01"):
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    now = datetime.now(UTC)
    valid_from = now - timedelta(seconds=5)
    valid_until = now + timedelta(days=30)
    proof = private_key.sign(
        canonical_key_registration_proof_payload(
            tenant_id=tenant_id,
            key_id=key_id,
            audience="aegis-host-broker",
            public_key=public_key,
            valid_from=valid_from,
            valid_until=valid_until,
        )
    )
    return {
        "key_id": key_id,
        "audience": "aegis-host-broker",
        "public_key_base64url": base64.urlsafe_b64encode(public_key).decode().rstrip("="),
        "proof_signature_base64url": base64.urlsafe_b64encode(proof).decode().rstrip("="),
        "valid_from": valid_from.isoformat(),
        "valid_until": valid_until.isoformat(),
    }


def test_admin_can_register_and_revoke_public_key_with_audit(
    broker_key_api_environment,
):
    client, factory, values = broker_key_api_environment
    auth = headers(values["admin_token"], values["org_one_id"])
    payload = key_payload(values["org_one_id"])

    created = client.post("/v1/broker/authorization-keys", json=payload, headers=auth)
    assert created.status_code == 201
    assert created.json()["key_id"] == payload["key_id"]
    assert created.json()["audience"] == payload["audience"]
    assert "public_key" not in created.text
    assert "private_key" not in created.text

    inventory = client.get("/v1/broker/authorization-keys", headers=auth)
    assert inventory.status_code == 200
    assert inventory.json()["total"] == 1
    assert inventory.json()["items"][0]["key_id"] == payload["key_id"]

    with factory() as session:
        registered = session.scalar(
            select(BrokerAuthorizationKey).where(
                BrokerAuthorizationKey.tenant_id == values["org_one_id"],
                BrokerAuthorizationKey.key_id == payload["key_id"],
            )
        )
        assert registered is not None
        assert registered.created_by == values["admin_id"]
        audit = session.scalar(
            select(AuditRecord).where(
                AuditRecord.action == "broker.authorization_key.registered"
            )
        )
        assert audit is not None
        assert audit.actor_id == values["admin_id"]

    revoked = client.delete(
        f"/v1/broker/authorization-keys/{payload['key_id']}", headers=auth
    )
    assert revoked.status_code == 200
    assert revoked.json() == {"key_id": payload["key_id"], "revoked": True}

    repeated = client.delete(
        f"/v1/broker/authorization-keys/{payload['key_id']}", headers=auth
    )
    assert repeated.status_code == 200
    assert repeated.json()["revoked"] is False

    active_inventory = client.get("/v1/broker/authorization-keys", headers=auth)
    all_inventory = client.get(
        "/v1/broker/authorization-keys?include_revoked=true", headers=auth
    )
    assert active_inventory.json()["total"] == 0
    assert all_inventory.json()["total"] == 1
    assert all_inventory.json()["items"][0]["key_id"] == payload["key_id"]
    assert all_inventory.json()["items"][0]["revoked_at"] is not None


def test_broker_key_routes_enforce_operator_permissions_and_tenant_scope(
    broker_key_api_environment,
):
    client, factory, values = broker_key_api_environment
    payload = key_payload(values["org_one_id"])

    auditor_headers = headers(values["auditor_token"], values["org_one_id"])
    denied = client.post(
        "/v1/broker/authorization-keys", json=payload, headers=auditor_headers
    )
    assert denied.status_code == 403
    denied_inventory = client.get(
        "/v1/broker/authorization-keys", headers=auditor_headers
    )
    assert denied_inventory.status_code == 403

    cross_tenant = client.post(
        "/v1/broker/authorization-keys",
        json=payload,
        headers=headers(values["admin_token"], values["org_two_id"]),
    )
    assert cross_tenant.status_code == 403

    with factory() as session:
        assert session.scalar(select(BrokerAuthorizationKey)) is None
        assert session.scalar(select(AuditRecord)) is None


def test_broker_key_routes_reject_invalid_key_material_and_lifetime(
    broker_key_api_environment,
):
    client, _factory, values = broker_key_api_environment
    auth = headers(values["admin_token"], values["org_one_id"])

    invalid_key = key_payload(values["org_one_id"])
    invalid_key["public_key_base64url"] = "not-a-valid-public-key"
    response = client.post(
        "/v1/broker/authorization-keys", json=invalid_key, headers=auth
    )
    assert response.status_code == 422

    invalid_proof = key_payload(values["org_one_id"], "invalid-proof")
    invalid_proof["proof_signature_base64url"] = "A" * 86
    response = client.post(
        "/v1/broker/authorization-keys", json=invalid_proof, headers=auth
    )
    assert response.status_code == 422

    tampered_claims = key_payload(values["org_one_id"], "tampered-claims")
    tampered_claims["audience"] = "other-audience"
    response = client.post(
        "/v1/broker/authorization-keys", json=tampered_claims, headers=auth
    )
    assert response.status_code == 422

    long_lifetime = key_payload(values["org_one_id"], "too-long")
    long_lifetime["valid_until"] = (
        datetime.now(UTC) + timedelta(days=91)
    ).isoformat()
    response = client.post(
        "/v1/broker/authorization-keys", json=long_lifetime, headers=auth
    )
    assert response.status_code == 422

    with_private_key = key_payload(values["org_one_id"], "extra-private")
    with_private_key["private_key"] = "must-never-be-accepted"
    response = client.post(
        "/v1/broker/authorization-keys", json=with_private_key, headers=auth
    )
    assert response.status_code == 422


def test_broker_key_routes_reject_duplicate_key_ids(broker_key_api_environment):
    client, _factory, values = broker_key_api_environment
    auth = headers(values["admin_token"], values["org_one_id"])
    payload = key_payload(values["org_one_id"])

    first = client.post("/v1/broker/authorization-keys", json=payload, headers=auth)
    second = client.post("/v1/broker/authorization-keys", json=payload, headers=auth)

    assert first.status_code == 201
    assert second.status_code == 409



def test_revoked_or_downgraded_membership_cannot_manage_broker_keys(
    broker_key_api_environment,
):
    client, factory, values = broker_key_api_environment
    payload = key_payload(values["org_one_id"], "membership-check")

    with factory() as session:
        membership = session.scalar(
            select(OrganizationMembership).where(
                OrganizationMembership.organization_id == values["org_one_id"],
                OrganizationMembership.operator_id == values["admin_id"],
            )
        )
        membership.is_active = False
        session.commit()

    revoked_membership = client.post(
        "/v1/broker/authorization-keys",
        json=payload,
        headers=headers(values["admin_token"], values["org_one_id"]),
    )
    assert revoked_membership.status_code == 403

    with factory() as session:
        membership = session.scalar(
            select(OrganizationMembership).where(
                OrganizationMembership.organization_id == values["org_one_id"],
                OrganizationMembership.operator_id == values["admin_id"],
            )
        )
        membership.is_active = True
        membership.role = "security_operator"
        session.commit()

    downgraded_role = client.post(
        "/v1/broker/authorization-keys",
        json=payload,
        headers=headers(values["admin_token"], values["org_one_id"]),
    )
    assert downgraded_role.status_code == 403



def test_broker_key_rotation_is_atomic_and_preserves_one_active_key(
    broker_key_api_environment,
):
    client, factory, values = broker_key_api_environment
    auth = headers(values["admin_token"], values["org_one_id"])
    original = key_payload(values["org_one_id"], "rotation-old")
    created = client.post(
        "/v1/broker/authorization-keys", json=original, headers=auth
    )
    assert created.status_code == 201

    replacement = key_payload(values["org_one_id"], "rotation-new")
    rotated = client.post(
        "/v1/broker/authorization-keys/rotate",
        json={"old_key_id": "rotation-old", "replacement": replacement},
        headers=auth,
    )
    assert rotated.status_code == 201
    assert rotated.json()["key_id"] == "rotation-new"

    active = client.get("/v1/broker/authorization-keys", headers=auth)
    assert active.json()["total"] == 1
    assert active.json()["items"][0]["key_id"] == "rotation-new"
    assert active.json()["items"][0]["revoked_at"] is None
    all_keys = client.get(
        "/v1/broker/authorization-keys?include_revoked=true", headers=auth
    )
    revoked_item = next(
        item for item in all_keys.json()["items"] if item["key_id"] == "rotation-old"
    )
    assert revoked_item["revoked_at"] is not None

    with factory() as session:
        old_key = session.scalar(
            select(BrokerAuthorizationKey).where(
                BrokerAuthorizationKey.tenant_id == values["org_one_id"],
                BrokerAuthorizationKey.key_id == "rotation-old",
            )
        )
        new_key = session.scalar(
            select(BrokerAuthorizationKey).where(
                BrokerAuthorizationKey.tenant_id == values["org_one_id"],
                BrokerAuthorizationKey.key_id == "rotation-new",
            )
        )
        assert old_key.revoked_at is not None
        assert new_key.revoked_at is None

    failed_replacement = key_payload(values["org_one_id"], "rotation-failed")
    failed = client.post(
        "/v1/broker/authorization-keys/rotate",
        json={"old_key_id": "missing-old", "replacement": failed_replacement},
        headers=auth,
    )
    assert failed.status_code == 404
    with factory() as session:
        assert session.scalar(
            select(BrokerAuthorizationKey).where(
                BrokerAuthorizationKey.tenant_id == values["org_one_id"],
                BrokerAuthorizationKey.key_id == "rotation-failed",
            )
        ) is None
