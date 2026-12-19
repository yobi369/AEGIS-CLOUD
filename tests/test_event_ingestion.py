import base64
import json
import os
import secrets
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from aegis_cloud.config import Settings
from aegis_cloud.main import create_app
from aegis_cloud.models import Agent, AuditRecord, Base, Organization, SecurityAlert, TelemetryEvent
from aegis_cloud.rate_limits import AgentQuotaLimiter
from aegis_cloud.security import (
    agent_event_signing_message,
    issue_agent_signing_key,
    issue_agent_token,
)


@pytest.fixture
def tenant_environment():
    database_url = os.environ.get("AEGIS_TEST_DATABASE_URL", "sqlite://")
    app = create_app(Settings(environment="test", database_url=database_url))
    Base.metadata.drop_all(app.state.engine)
    Base.metadata.create_all(app.state.engine)
    factory = sessionmaker(bind=app.state.engine, expire_on_commit=False)
    with factory() as session:
        org_one = Organization(name="Tenant One")
        org_two = Organization(name="Tenant Two")
        session.add_all([org_one, org_two])
        session.flush()
        agent_one, token_one = issue_agent_token(
            session, organization_id=org_one.id, name="edge-one"
        )
        agent_two, token_two = issue_agent_token(
            session, organization_id=org_two.id, name="edge-two"
        )
        key_id_one, private_key_one = issue_agent_signing_key(session, agent_one)
        key_id_two, private_key_two = issue_agent_signing_key(session, agent_two)
        assert agent_one.signing_key_algorithm == "ed25519"
        assert agent_two.signing_key_algorithm == "ed25519"
        session.commit()
        ids = (org_one.id, org_two.id, agent_one.id, agent_two.id)
        credentials = (
            {"token": token_one, "key_id": str(key_id_one), "private_key": private_key_one},
            {"token": token_two, "key_id": str(key_id_two), "private_key": private_key_two},
        )
    try:
        yield TestClient(app), factory, credentials, ids
    finally:
        Base.metadata.drop_all(app.state.engine)
        app.state.engine.dispose()


def signed_headers(credential, body_bytes, *, nonce=None, timestamp=None):
    timestamp = timestamp or str(int(datetime.now(UTC).timestamp()))
    nonce = nonce or secrets.token_urlsafe(24)
    private_bytes = base64.urlsafe_b64decode(
        credential["private_key"] + "=" * (-len(credential["private_key"]) % 4)
    )
    algorithm = credential.get("algorithm", "ed25519")
    if algorithm == "ed25519":
        private_key = Ed25519PrivateKey.from_private_bytes(private_bytes)

        def sign(message):
            return private_key.sign(message)

    elif algorithm == "ecdsa-p256-sha256":
        private_key = serialization.load_der_private_key(private_bytes, password=None)

        def sign(message):
            return private_key.sign(message, ec.ECDSA(hashes.SHA256()))

    else:
        raise AssertionError("unsupported test signing algorithm")
    message = agent_event_signing_message(
        key_id=credential["key_id"],
        timestamp=timestamp,
        nonce=nonce,
        body=body_bytes,
    )
    signature = base64.urlsafe_b64encode(sign(message)).rstrip(b"=").decode()
    return {
        "Authorization": "Bearer " + credential["token"],
        "Content-Type": "application/json",
        "X-AEGIS-Key-Id": credential["key_id"],
        "X-AEGIS-Timestamp": timestamp,
        "X-AEGIS-Nonce": nonce,
        "X-AEGIS-Signature": signature,
    }


def post_event(client, body, credential, *, nonce=None, timestamp=None, signature_body=None):
    body_bytes = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    signed_body = body_bytes if signature_body is None else signature_body
    headers = signed_headers(credential, signed_body, nonce=nonce, timestamp=timestamp)
    return client.post("/v1/events", content=body_bytes, headers=headers)


def event_body(event_id=None):
    return {
        "event_id": str(event_id or uuid4()),
        "schema_version": 1,
        "event_type": "network.flow.observed",
        "occurred_at": datetime.now(UTC).isoformat(),
        "payload": {"source": "edge", "bytes": 128},
    }


def test_event_requires_agent_authentication(tenant_environment):
    client, _, _, _ = tenant_environment
    response = client.post("/v1/events", json=event_body())
    assert response.status_code == 401


def test_valid_bearer_without_signature_is_rejected(tenant_environment):
    client, _factory, tokens, _ids = tenant_environment
    response = client.post(
        "/v1/events",
        json=event_body(),
        headers={"Authorization": "Bearer " + tokens[0]["token"]},
    )
    assert response.status_code == 401


def test_event_is_bound_to_credential_tenant_and_audited(tenant_environment):
    client, factory, tokens, ids = tenant_environment
    org_one_id, org_two_id, agent_one_id, _ = ids
    body = event_body()
    response = post_event(client, body, tokens[0])
    assert response.status_code == 202
    assert response.json()["accepted"] is True

    with factory() as session:
        event = session.scalar(
            select(TelemetryEvent).where(
                TelemetryEvent.event_id == UUID(body["event_id"])
            )
        )
        audit = session.scalar(
            select(AuditRecord).where(AuditRecord.target_id == event.event_id)
        )
        assert event.organization_id == org_one_id
        assert event.organization_id != org_two_id
        assert event.agent_id == agent_one_id
        assert audit.organization_id == org_one_id
        assert audit.actor_id == agent_one_id


def test_client_cannot_supply_or_override_tenant_identity(tenant_environment):
    client, factory, tokens, ids = tenant_environment
    body = event_body()
    body["organization_id"] = str(ids[1])
    response = post_event(client, body, tokens[0])
    assert response.status_code == 422
    with factory() as session:
        assert session.scalar(select(TelemetryEvent)) is None


@pytest.mark.parametrize(
    "timestamp",
    [
        datetime.now(UTC) - timedelta(days=2),
        datetime.now(UTC) + timedelta(minutes=10),
    ],
)
def test_event_outside_freshness_window_is_rejected_without_persistence(
    tenant_environment, timestamp
):
    client, factory, tokens, _ids = tenant_environment
    body = event_body()
    body["occurred_at"] = timestamp.isoformat()
    response = post_event(client, body, tokens[0])
    assert response.status_code == 422
    assert response.json()["detail"] == (
        "Event timestamp is outside the accepted freshness window"
    )
    with factory() as session:
        assert session.scalar(select(TelemetryEvent)) is None
        assert session.scalar(select(AuditRecord)) is None


def test_signed_event_rejects_body_tampering(tenant_environment):
    client, _factory, tokens, _ids = tenant_environment
    body = event_body()
    original = json.dumps(body, separators=(",", ":")).encode("utf-8")
    tampered_body = {**body, "payload": {"source": "changed"}}
    tampered = json.dumps(
        tampered_body, separators=(",", ":")
    ).encode("utf-8")
    headers = signed_headers(tokens[0], original)
    response = client.post("/v1/events", content=tampered, headers=headers)
    assert response.status_code == 401


def test_signed_event_rejects_replayed_nonce(tenant_environment):
    client, _factory, tokens, _ids = tenant_environment
    nonce = secrets.token_urlsafe(24)
    assert post_event(client, event_body(), tokens[0], nonce=nonce).status_code == 202
    replay = post_event(client, event_body(), tokens[0], nonce=nonce)
    assert replay.status_code == 409
    assert replay.json()["detail"] == "Signed event nonce has already been used"


def test_unknown_registered_signature_algorithm_fails_closed(tenant_environment):
    client, factory, tokens, ids = tenant_environment
    with factory() as session:
        agent = session.get(Agent, ids[2])
        agent.signing_key_algorithm = "ecdsa-p256-sha256"
        session.commit()

    response = post_event(client, event_body(), tokens[0])
    assert response.status_code == 401



def test_ecdsa_p256_agent_signature_is_accepted_and_bound_to_registered_algorithm(
    tenant_environment,
):
    client, factory, tokens, ids = tenant_environment
    with factory() as session:
        agent = session.get(Agent, ids[2])
        key_id, private_key = issue_agent_signing_key(
            session, agent, algorithm="ecdsa-p256-sha256"
        )
        session.commit()
        ecdsa_credential = {
            "token": tokens[0]["token"],
            "key_id": str(key_id),
            "private_key": private_key,
            "algorithm": "ecdsa-p256-sha256",
        }

    body = event_body()
    response = post_event(client, body, ecdsa_credential)
    assert response.status_code == 202

    with factory() as session:
        agent = session.get(Agent, ids[2])
        assert agent.signing_key_algorithm == "ecdsa-p256-sha256"
        assert len(agent.signing_public_key) > 64


def test_ecdsa_p256_signature_rejects_body_tampering(tenant_environment):
    client, factory, tokens, ids = tenant_environment
    with factory() as session:
        agent = session.get(Agent, ids[2])
        key_id, private_key = issue_agent_signing_key(
            session, agent, algorithm="ecdsa-p256-sha256"
        )
        session.commit()
    credential = {
        "token": tokens[0]["token"],
        "key_id": str(key_id),
        "private_key": private_key,
        "algorithm": "ecdsa-p256-sha256",
    }
    body = event_body()
    original = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    headers = signed_headers(credential, original)
    tampered = json.dumps(
        {**body, "payload": {"changed": True}},
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    response = client.post("/v1/events", content=tampered, headers=headers)
    assert response.status_code == 401


def test_noncanonical_signature_encoding_is_rejected(tenant_environment):
    client, _factory, tokens, _ids = tenant_environment
    body = event_body()
    body_bytes = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    headers = signed_headers(tokens[0], body_bytes)
    headers["X-AEGIS-Signature"] += "="
    response = client.post("/v1/events", content=body_bytes, headers=headers)
    assert response.status_code == 401


def test_signing_key_rotation_invalidates_previous_key(tenant_environment):
    client, factory, tokens, ids = tenant_environment
    with factory() as session:
        agent = session.get(Agent, ids[2])
        issue_agent_signing_key(session, agent)
        session.commit()
    response = post_event(client, event_body(), tokens[0])
    assert response.status_code == 401


def test_signed_event_rejects_expired_signature_timestamp(tenant_environment):
    client, _factory, tokens, _ids = tenant_environment
    stale_timestamp = str(int(datetime.now(UTC).timestamp()) - 600)
    response = post_event(
        client, event_body(), tokens[0], timestamp=stale_timestamp
    )
    assert response.status_code == 401


def test_duplicate_event_is_rejected_idempotently(tenant_environment):
    client, factory, tokens, _ = tenant_environment
    body = event_body()
    assert post_event(client, body, tokens[0]).status_code == 202
    assert post_event(client, body, tokens[0]).status_code == 409
    with factory() as session:
        assert len(session.scalars(select(TelemetryEvent)).all()) == 1
        assert len(session.scalars(select(AuditRecord)).all()) == 1


def test_revoked_agent_credential_is_rejected(tenant_environment):
    client, factory, tokens, ids = tenant_environment
    with factory() as session:
        agent = session.get(Agent, ids[2])
        agent.revoked_at = datetime.now(UTC)
        session.commit()
    response = post_event(client, event_body(), tokens[0])
    assert response.status_code == 401



def test_database_rejects_agent_from_a_different_tenant(tenant_environment):
    _, factory, _, ids = tenant_environment
    org_one_id, _, _, agent_two_id = ids
    with factory() as session:
        event = TelemetryEvent(
            organization_id=org_one_id,
            agent_id=agent_two_id,
            event_id=uuid4(),
            schema_version=1,
            event_type="network.flow.observed",
            occurred_at=datetime.now(UTC),
            payload={"source": "invalid-cross-tenant-test"},
        )
        session.add(event)
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()



def test_five_failed_logins_create_one_persisted_alert_with_evidence(tenant_environment):
    client, factory, tokens, ids = tenant_environment
    organization_id, _other_org_id, agent_id, _other_agent_id = ids
    base_time = datetime.now(UTC).replace(second=0, microsecond=0)
    for minute in range(5):
        body = {
            "event_id": str(uuid4()),
            "schema_version": 1,
            "event_type": "auth.login.failed",
            "occurred_at": (base_time + timedelta(minutes=minute)).isoformat(),
            "payload": {"source_ip": "203.0.113.25"},
        }
        response = post_event(client, body, tokens[0])
        assert response.status_code == 202

    with factory() as session:
        alerts = session.scalars(
            select(SecurityAlert).where(
                SecurityAlert.organization_id == organization_id
            )
        ).all()
        detection_audit = session.scalar(
            select(AuditRecord).where(
                AuditRecord.action == "detection.alert.created"
            )
        )
        assert len(alerts) == 1
        assert alerts[0].rule_id == "AUTH-001"
        assert alerts[0].status == "open"
        assert alerts[0].severity == "medium"
        assert alerts[0].evidence_count == 5
        assert len(alerts[0].evidence_event_ids) == 5
        assert detection_audit.organization_id == organization_id
        assert detection_audit.actor_id == agent_id
        assert detection_audit.target_id == alerts[0].id

        alerts[0].status = "resolved"
        alerts[0].resolved_at = datetime.now(UTC)
        alerts[0].resolution_summary = "Previously investigated."
        session.commit()

    reopened = post_event(
        client,
        {
            "event_id": str(uuid4()),
            "schema_version": 1,
            "event_type": "auth.login.failed",
            "occurred_at": (base_time + timedelta(minutes=5)).isoformat(),
            "payload": {"source_ip": "203.0.113.25"},
        },
        tokens[0],
    )
    assert reopened.status_code == 202
    with factory() as session:
        alert = session.scalar(
            select(SecurityAlert).where(
                SecurityAlert.organization_id == organization_id
            )
        )
        reopen_audit = session.scalar(
            select(AuditRecord).where(AuditRecord.action == "alert.reopened")
        )
        assert alert.status == "open"
        assert alert.resolved_at is None
        assert alert.resolution_summary is None
        assert alert.evidence_count == 6
        assert reopen_audit.target_id == alert.id


def test_ingestion_returns_429_after_agent_quota_is_exhausted(tenant_environment):
    client, _factory, tokens, _ids = tenant_environment
    client.app.state.agent_quota_limiter = AgentQuotaLimiter(
        None, per_minute=1, per_day=100
    )
    assert post_event(client, event_body(), tokens[0]).status_code == 202
    limited = post_event(client, event_body(), tokens[0])
    assert limited.status_code == 429
    assert int(limited.headers["retry-after"]) >= 1
    assert limited.json()["detail"] == "Agent or tenant ingestion quota exceeded"


def test_ingestion_fails_closed_when_shared_quota_backend_is_unavailable(tenant_environment):
    class BrokenRedis:
        def eval(self, *_args):
            raise ConnectionError("redis unavailable")

    client, _factory, tokens, _ids = tenant_environment
    client.app.state.agent_quota_limiter = AgentQuotaLimiter(
        None, per_minute=10, per_day=100, redis_client=BrokenRedis()
    )
    response = client.post(
        "/v1/events",
        json=event_body(),
        headers={"Authorization": "Bearer " + tokens[0]["token"]},
    )
    assert response.status_code == 503
    assert response.headers["retry-after"] == "5"
