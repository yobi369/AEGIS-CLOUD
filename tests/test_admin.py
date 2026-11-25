import json
from uuid import UUID

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis_cloud.admin import create_organization, issue_agent_credential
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
