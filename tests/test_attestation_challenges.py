import os
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from aegis_cloud.attestation_challenges import (
    ATTESTATION_CHALLENGE_TTL,
    consume_attestation_challenge,
    issue_attestation_challenge,
)
from aegis_cloud.attestation_models import AttestationChallenge
from aegis_cloud.config import Settings
from aegis_cloud.main import create_app
from aegis_cloud.models import AuditRecord, Base, Organization
from aegis_cloud.security import issue_agent_token


def _agent(session, name):
    organization = Organization(name=f"org-{name}")
    session.add(organization)
    session.flush()
    agent, token = issue_agent_token(
        session, organization_id=organization.id, name=name
    )
    session.flush()
    return agent, token


def test_challenge_is_agent_bound_hash_only_and_short_lived(db_session):
    agent, _ = _agent(db_session, "edge-a")
    now = datetime.now(UTC)
    challenge_id, challenge, expires_at = issue_attestation_challenge(
        db_session, agent_id=agent.id, purpose="device_enrollment", now=now
    )
    row = db_session.get(AttestationChallenge, challenge_id)
    assert row is not None
    assert row.agent_id == agent.id
    assert row.challenge_hash != challenge
    assert len(row.challenge_hash) == 64
    assert expires_at == now + ATTESTATION_CHALLENGE_TTL
    assert challenge not in row.challenge_hash


def test_challenge_consumption_is_single_use_and_bound_to_agent_and_purpose(db_session):
    agent, _ = _agent(db_session, "edge-a")
    other_agent, _ = _agent(db_session, "edge-b")
    challenge_id, challenge, _ = issue_attestation_challenge(
        db_session, agent_id=agent.id, purpose="device_enrollment"
    )
    assert not consume_attestation_challenge(
        db_session,
        agent_id=other_agent.id,
        challenge_id=challenge_id,
        challenge=challenge,
        purpose="device_enrollment",
    )
    assert not consume_attestation_challenge(
        db_session,
        agent_id=agent.id,
        challenge_id=challenge_id,
        challenge=challenge,
        purpose="signing_key_rotation",
    )
    assert consume_attestation_challenge(
        db_session,
        agent_id=agent.id,
        challenge_id=challenge_id,
        challenge=challenge,
        purpose="device_enrollment",
    )
    db_session.commit()
    assert not consume_attestation_challenge(
        db_session,
        agent_id=agent.id,
        challenge_id=challenge_id,
        challenge=challenge,
        purpose="device_enrollment",
    )


def test_expired_challenge_cannot_be_consumed(db_session):
    agent, _ = _agent(db_session, "edge-expired")
    issued = datetime.now(UTC) - timedelta(seconds=ATTESTATION_CHALLENGE_TTL.total_seconds() + 1)
    challenge_id, challenge, _ = issue_attestation_challenge(
        db_session, agent_id=agent.id, purpose="device_enrollment", now=issued
    )
    assert not consume_attestation_challenge(
        db_session,
        agent_id=agent.id,
        challenge_id=challenge_id,
        challenge=challenge,
        purpose="device_enrollment",
        now=datetime.now(UTC),
    )


def test_invalid_purpose_and_unknown_challenge_fail_closed(db_session):
    agent, _ = _agent(db_session, "edge-invalid")
    try:
        issue_attestation_challenge(
            db_session, agent_id=agent.id, purpose="arbitrary-purpose"
        )
    except ValueError:
        pass
    else:
        raise AssertionError("unsupported purpose must be rejected")
    assert not consume_attestation_challenge(
        db_session,
        agent_id=agent.id,
        challenge_id=uuid4(),
        challenge="x" * 43,
        purpose="device_enrollment",
    )


def test_api_requires_agent_auth_and_returns_one_time_challenge():
    database_url = os.environ.get("AEGIS_TEST_DATABASE_URL", "sqlite://")
    app = create_app(Settings(environment="test", database_url=database_url))
    Base.metadata.drop_all(app.state.engine)
    Base.metadata.create_all(app.state.engine)
    factory = sessionmaker(bind=app.state.engine, expire_on_commit=False)
    try:
        with factory() as session:
            organization = Organization(name="attestation-api-tenant")
            session.add(organization)
            session.flush()
            agent, token = issue_agent_token(
                session, organization_id=organization.id, name="attestation-api-agent"
            )
            organization_id = organization.id
            agent_id = agent.id
            session.commit()

        with TestClient(app) as client:
            unauthenticated = client.post(
                "/v1/attestation/challenges", json={"purpose": "device_enrollment"}
            )
            assert unauthenticated.status_code == 401
            response = client.post(
                "/v1/attestation/challenges",
                json={"purpose": "device_enrollment"},
                headers={"Authorization": "Bearer " + token},
            )
            assert response.status_code == 201
            body = response.json()
            assert body["purpose"] == "device_enrollment"
            assert len(body["challenge"]) >= 40
            assert body["challenge_id"]
            assert body["expires_at"]

        with factory() as session:
            audit = session.scalar(
                select(AuditRecord).where(
                    AuditRecord.action == "attestation.challenge.issued",
                    AuditRecord.target_id == UUID(body["challenge_id"]),
                )
            )
            assert audit is not None
            assert audit.organization_id == organization_id
            assert audit.actor_id == agent_id
            assert audit.details["purpose"] == "device_enrollment"
    finally:
        Base.metadata.drop_all(app.state.engine)
        app.state.engine.dispose()


def test_revoked_agent_cannot_consume_challenge(db_session):
    agent, _ = _agent(db_session, "edge-revoked")
    challenge_id, challenge, _ = issue_attestation_challenge(
        db_session, agent_id=agent.id, purpose="device_enrollment"
    )
    agent.revoked_at = datetime.now(UTC)
    db_session.flush()
    assert not consume_attestation_challenge(
        db_session,
        agent_id=agent.id,
        challenge_id=challenge_id,
        challenge=challenge,
        purpose="device_enrollment",
    )



def test_challenge_endpoint_enforces_per_agent_quota_and_returns_retry_after():
    database_url = os.environ.get("AEGIS_TEST_DATABASE_URL", "sqlite://")
    app = create_app(
        Settings(
            environment="test",
            database_url=database_url,
            attestation_challenge_per_minute=1,
            attestation_challenge_per_day=10,
        )
    )
    Base.metadata.drop_all(app.state.engine)
    Base.metadata.create_all(app.state.engine)
    factory = sessionmaker(bind=app.state.engine, expire_on_commit=False)
    try:
        with factory() as session:
            organization = Organization(name="attestation-quota-tenant")
            session.add(organization)
            session.flush()
            _agent_record, token = issue_agent_token(
                session, organization_id=organization.id, name="quota-agent"
            )
            session.commit()

        with TestClient(app) as client:
            headers = {"Authorization": "Bearer " + token}
            first = client.post(
                "/v1/attestation/challenges",
                json={"purpose": "device_enrollment"},
                headers=headers,
            )
            assert first.status_code == 201
            limited = client.post(
                "/v1/attestation/challenges",
                json={"purpose": "device_enrollment"},
                headers=headers,
            )
            assert limited.status_code == 429
            assert limited.json()["detail"] == "Attestation challenge issuance limit exceeded"
            assert limited.headers["retry-after"].isdigit()
    finally:
        Base.metadata.drop_all(app.state.engine)
        app.state.engine.dispose()
