from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy import select

from aegis_cloud.attestation_challenges import (
    ATTESTATION_CHALLENGE_TTL,
    consume_attestation_challenge,
    issue_attestation_challenge,
)
from aegis_cloud.attestation_models import AttestationChallenge
from aegis_cloud.models import AuditRecord, Organization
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


def test_api_requires_agent_auth_and_returns_one_time_challenge(tenant_environment):
    client, factory, credentials, ids = tenant_environment
    unauthenticated = client.post(
        "/v1/attestation/challenges", json={"purpose": "device_enrollment"}
    )
    assert unauthenticated.status_code == 401
    response = client.post(
        "/v1/attestation/challenges",
        json={"purpose": "device_enrollment"},
        headers={"Authorization": "Bearer " + credentials[0]["token"]},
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
        assert audit.organization_id == ids[0]
        assert audit.actor_id == ids[2]
        assert audit.details["purpose"] == "device_enrollment"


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
