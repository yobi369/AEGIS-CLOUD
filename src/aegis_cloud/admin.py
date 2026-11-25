"""Trusted local operator commands for initial tenant and agent provisioning."""

import argparse
import json
import secrets
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy.orm import Session, sessionmaker

from aegis_cloud.config import get_settings
from aegis_cloud.db import build_engine
from aegis_cloud.models import Agent, Organization
from aegis_cloud.security import hash_token, issue_agent_token


def create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="aegis-admin")
    commands = parser.add_subparsers(dest="command", required=True)

    create_org = commands.add_parser("create-org", help="Create an organization")
    create_org.add_argument("--name", required=True)

    create_agent = commands.add_parser("issue-agent", help="Issue a one-time agent token")
    create_agent.add_argument("--organization-id", required=True, type=UUID)
    create_agent.add_argument("--name", required=True)

    revoke_agent = commands.add_parser("revoke-agent", help="Revoke an agent credential")
    revoke_agent.add_argument("--agent-id", required=True, type=UUID)

    rotate_agent = commands.add_parser(
        "rotate-agent", help="Replace an active agent token; old token stops working immediately"
    )
    rotate_agent.add_argument("--agent-id", required=True, type=UUID)
    return parser


def main() -> None:
    args = create_parser().parse_args()
    engine = build_engine(get_settings().database_url)
    factory = sessionmaker(bind=engine, expire_on_commit=False)

    try:
        with factory() as session:
            if args.command == "create-org":
                create_organization(session, args.name)
            elif args.command == "issue-agent":
                issue_agent_credential(session, args.organization_id, args.name)
            elif args.command == "revoke-agent":
                revoke_agent_credential(session, args.agent_id)
            elif args.command == "rotate-agent":
                rotate_agent_credential(session, args.agent_id)
    finally:
        engine.dispose()


def create_organization(session: Session, name: str) -> Organization:
    """Create an organization through an authenticated local operator workflow."""
    normalized = name.strip()
    if not normalized or len(normalized) > 160:
        raise SystemExit("Organization name must contain 1 to 160 characters.")
    organization = Organization(name=normalized)
    session.add(organization)
    session.commit()
    print(str(organization.id))
    return organization


def issue_agent_credential(session: Session, organization_id: UUID, name: str) -> None:
    """Issue a high-entropy agent token and print it once for secure handoff."""
    normalized = name.strip()
    if not normalized or len(normalized) > 120:
        raise SystemExit("Agent name must contain 1 to 120 characters.")
    organization = session.get(Organization, organization_id)
    if organization is None or not organization.is_active:
        raise SystemExit("Organization not found or inactive.")
    agent, token = issue_agent_token(
        session,
        organization_id=organization_id,
        name=normalized,
    )
    session.commit()
    print(
        json.dumps(
            {
                "agent_id": str(agent.id),
                "organization_id": str(organization_id),
                "token": token,
            }
        )
    )


if __name__ == "__main__":
    main()



def revoke_agent_credential(session: Session, agent_id: UUID) -> None:
    """Revoke an agent token without revealing or recovering its plaintext value."""
    agent = session.get(Agent, agent_id)
    if agent is None:
        raise SystemExit("Agent not found.")
    if agent.revoked_at is None:
        agent.revoked_at = datetime.now(UTC)
        session.commit()
    print(str(agent.id))


def rotate_agent_credential(session: Session, agent_id: UUID) -> None:
    """Atomically replace an active agent token and reveal the replacement once."""
    agent = session.get(Agent, agent_id)
    if agent is None:
        raise SystemExit("Agent not found.")
    if agent.revoked_at is not None:
        raise SystemExit("Agent credential is revoked; issue a new agent instead.")
    organization = session.get(Organization, agent.organization_id)
    if organization is None or not organization.is_active:
        raise SystemExit("Organization not found or inactive.")

    token = secrets.token_urlsafe(32)
    agent.token_hash = hash_token(token)
    session.commit()
    print(json.dumps({"agent_id": str(agent.id), "token": token}))
