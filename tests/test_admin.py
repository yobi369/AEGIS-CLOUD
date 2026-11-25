import json
from uuid import UUID

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis_cloud.admin import (
    create_organization,
    issue_agent_credential,
    revoke_agent_credential,
    rotate_agent_credential,
)
from aegis_cloud.models import Agent, Organization
from aegis_cloud.security import hash_token


def test_local_provisioning_creates_org_and_stores_only_token_hash(
    db_session: Session, capsys
):
    organization = create_organization(db_session, "  Example Org  ")
    assert organization.name == "Example Org"
    assert UUID(capsys.readouterr().out.strip()) == organization.id

    issue_agent_credential(db_session, organization.id, "edge-a")
    output = json.loads(capsys.readouterr().out)
    stored_agent = db_session.scalar(
        select(Agent).where(Agent.id == UUID(output["agent_id"]))
    )
    assert output["organization_id"] == str(organization.id)
    assert stored_agent.token_hash == hash_token(output["token"])
    assert stored_agent.token_hash != output["token"]


def test_local_provisioning_rejects_inactive_organization(db_session: Session):
    organization = Organization(name="Suspended Org", is_active=False)
    db_session.add(organization)
    db_session.commit()

    with pytest.raises(SystemExit, match="not found or inactive"):
        issue_agent_credential(db_session, organization.id, "edge-a")



def test_local_operator_can_revoke_an_agent_credential(db_session: Session, capsys):
    organization = Organization(name="Revocation Org")
    db_session.add(organization)
    db_session.commit()
    issue_agent_credential(db_session, organization.id, "edge-revocable")
    output = json.loads(capsys.readouterr().out)
    agent_id = UUID(output["agent_id"])

    revoke_agent_credential(db_session, agent_id)
    assert capsys.readouterr().out.strip() == str(agent_id)
    agent = db_session.get(Agent, agent_id)
    assert agent.revoked_at is not None


def test_rotation_replaces_token_without_changing_agent_identity(db_session: Session, capsys):
    organization = Organization(name="Rotation Org")
    db_session.add(organization)
    db_session.commit()
    issue_agent_credential(db_session, organization.id, "edge-rotating")
    original = json.loads(capsys.readouterr().out)
    agent_id = UUID(original["agent_id"])
    original_hash = hash_token(original["token"])

    rotate_agent_credential(db_session, agent_id)
    replacement = json.loads(capsys.readouterr().out)
    agent = db_session.get(Agent, agent_id)

    assert replacement["agent_id"] == str(agent_id)
    assert replacement["token"] != original["token"]
    assert agent.token_hash == hash_token(replacement["token"])
    assert agent.token_hash != original_hash
    assert agent.revoked_at is None


def test_rotation_rejects_revoked_agent_without_reactivating_it(db_session: Session, capsys):
    organization = Organization(name="Revoked Rotation Org")
    db_session.add(organization)
    db_session.commit()
    issue_agent_credential(db_session, organization.id, "edge-revoked")
    agent_id = UUID(json.loads(capsys.readouterr().out)["agent_id"])
    revoke_agent_credential(db_session, agent_id)
    capsys.readouterr()

    with pytest.raises(SystemExit, match="credential is revoked"):
        rotate_agent_credential(db_session, agent_id)
    assert db_session.get(Agent, agent_id).revoked_at is not None
