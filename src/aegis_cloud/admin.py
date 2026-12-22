"""Trusted local operator commands for initial tenant and agent provisioning."""

import argparse
import json
import os
import secrets
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from aegis_cloud.config import get_settings
from aegis_cloud.db import build_engine
from aegis_cloud.models import Agent, Operator, Organization, OrganizationMembership
from aegis_cloud.security import hash_token, issue_agent_signing_key, issue_agent_token


def create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="aegis-admin")
    commands = parser.add_subparsers(dest="command", required=True)

    create_org = commands.add_parser("create-org", help="Create an organization")
    create_org.add_argument("--name", required=True)

    create_operator = commands.add_parser(
        "create-operator", help="Create an operator and organization membership locally"
    )
    create_operator.add_argument("--organization-id", required=True, type=UUID)
    create_operator.add_argument("--email", required=True)
    create_operator.add_argument("--display-name", required=True)
    create_operator.add_argument(
        "--role", required=True, choices=("owner", "admin", "security_operator", "auditor")
    )

    create_agent = commands.add_parser("issue-agent", help="Issue a one-time agent token")
    create_agent.add_argument("--organization-id", required=True, type=UUID)
    create_agent.add_argument("--name", required=True)
    create_agent.add_argument("--output-file", required=True, type=Path)
    create_agent.add_argument(
        "--signing-algorithm", choices=("ed25519", "ecdsa-p256-sha256"), default="ed25519"
    )

    rotate_signing = commands.add_parser(
        "rotate-agent-signing-key", help="Rotate an agent Ed25519 telemetry signing key"
    )
    rotate_signing.add_argument("--agent-id", required=True, type=UUID)
    rotate_signing.add_argument("--output-file", required=True, type=Path)
    rotate_signing.add_argument(
        "--algorithm", choices=("ed25519", "ecdsa-p256-sha256"), default="ed25519"
    )

    revoke_agent = commands.add_parser("revoke-agent", help="Revoke an agent credential")
    revoke_agent.add_argument("--agent-id", required=True, type=UUID)

    rotate_agent = commands.add_parser(
        "rotate-agent", help="Replace an active agent token; old token stops working immediately"
    )
    rotate_agent.add_argument("--agent-id", required=True, type=UUID)
    rotate_agent.add_argument("--output-file", required=True, type=Path)

    revoke_operator = commands.add_parser(
        "revoke-operator", help="Revoke an operator credential"
    )
    revoke_operator.add_argument("--operator-id", required=True, type=UUID)

    rotate_operator = commands.add_parser(
        "rotate-operator", help="Replace an active operator token"
    )
    rotate_operator.add_argument("--operator-id", required=True, type=UUID)
    return parser


def main() -> None:
    args = create_parser().parse_args()
    engine = build_engine(get_settings().database_url)
    factory = sessionmaker(bind=engine, expire_on_commit=False)

    try:
        with factory() as session:
            if args.command == "create-org":
                create_organization(session, args.name)
            elif args.command == "create-operator":
                create_operator_credential(
                    session, args.organization_id, args.email, args.display_name, args.role
                )
            elif args.command == "issue-agent":
                issue_agent_credential(
                    session, args.organization_id, args.name, output_file=args.output_file,
                    signing_algorithm=args.signing_algorithm,
                )
            elif args.command == "rotate-agent-signing-key":
                rotate_agent_signing_key(
                    session, args.agent_id, output_file=args.output_file, algorithm=args.algorithm
                )
            elif args.command == "revoke-agent":
                revoke_agent_credential(session, args.agent_id)
            elif args.command == "rotate-agent":
                rotate_agent_credential(session, args.agent_id, output_file=args.output_file)
            elif args.command == "revoke-operator":
                revoke_operator_credential(session, args.operator_id)
            elif args.command == "rotate-operator":
                rotate_operator_credential(session, args.operator_id)
    finally:
        engine.dispose()



def commit_secret_bundle(
    session: Session, payload: dict[str, str], output_file: Path | None
) -> None:
    """Commit a credential change and deliver its plaintext only to a protected file."""
    if output_file is None:
        session.commit()
        print(json.dumps(payload))
        return

    if os.name != "posix":
        raise SystemExit("Protected credential files currently require a POSIX host.")

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(output_file, flags, 0o600)
    except FileExistsError:
        raise SystemExit("Credential output already exists; refusing to overwrite it.") from None

    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as secret_file:
            secret_file.write(json.dumps(payload) + "\n")
            secret_file.flush()
            os.fsync(secret_file.fileno())
        session.commit()
    except Exception:
        output_file.unlink(missing_ok=True)
        raise
    print(f"Credential bundle written to {output_file}; file mode set to 0600.")


def create_organization(session: Session, name: str) -> Organization:
    """Create an organization through the trusted local provisioning workflow."""
    normalized = name.strip()
    if not normalized or len(normalized) > 160:
        raise SystemExit("Organization name must contain 1 to 160 characters.")
    organization = Organization(name=normalized)
    session.add(organization)
    session.commit()
    print(str(organization.id))
    return organization


def create_operator_credential(
    session: Session,
    organization_id: UUID,
    email: str,
    display_name: str,
    role: str,
) -> None:
    """Provision an operator locally; reveal its high-entropy token exactly once."""
    normalized_email = email.strip().lower()
    normalized_name = display_name.strip()
    allowed_roles = {"owner", "admin", "security_operator", "auditor"}
    if (
        not normalized_email
        or len(normalized_email) > 254
        or "@" not in normalized_email
        or normalized_email.startswith("@")
        or normalized_email.endswith("@")
    ):
        raise SystemExit("A valid email address of at most 254 characters is required.")
    if not normalized_name or len(normalized_name) > 160:
        raise SystemExit("Display name must contain 1 to 160 characters.")
    if role not in allowed_roles:
        raise SystemExit("Unsupported operator role.")

    organization = session.get(Organization, organization_id)
    if organization is None or not organization.is_active:
        raise SystemExit("Organization not found or inactive.")
    if session.scalar(select(Operator).where(Operator.email == normalized_email)):
        raise SystemExit("An operator with this email already exists.")

    token = secrets.token_urlsafe(32)
    operator = Operator(
        email=normalized_email,
        display_name=normalized_name,
        token_hash=hash_token(token),
    )
    session.add(operator)
    session.flush()
    session.add(
        OrganizationMembership(
            organization_id=organization_id,
            operator_id=operator.id,
            role=role,
        )
    )
    session.commit()
    print(
        json.dumps(
            {
                "operator_id": str(operator.id),
                "organization_id": str(organization_id),
                "email": normalized_email,
                "role": role,
                "token": token,
            }
        )
    )


def issue_agent_credential(
    session: Session, organization_id: UUID, name: str, output_file: Path | None = None,
    signing_algorithm: str = "ed25519",
) -> None:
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
    signing_key_id, signing_private_key = issue_agent_signing_key(
        session, agent, algorithm=signing_algorithm
    )
    commit_secret_bundle(
        session,
        {
            "agent_id": str(agent.id),
            "organization_id": str(organization_id),
            "token": token,
            "signing_key_id": str(signing_key_id),
            "signing_key_algorithm": signing_algorithm,
            "signing_private_key": signing_private_key,
        },
        output_file,
    )


def rotate_agent_signing_key(
    session: Session, agent_id: UUID, output_file: Path | None = None,
    algorithm: str = "ed25519",
) -> None:
    """Rotate an active agent's Ed25519 key and reveal the private key once."""
    agent = session.get(Agent, agent_id)
    if agent is None:
        raise SystemExit("Agent not found.")
    if agent.revoked_at is not None:
        raise SystemExit("Agent credential is revoked; issue a new agent instead.")
    organization = session.get(Organization, agent.organization_id)
    if organization is None or not organization.is_active:
        raise SystemExit("Organization not found or inactive.")
    key_id, private_key = issue_agent_signing_key(session, agent, algorithm=algorithm)
    commit_secret_bundle(
        session,
        {
            "agent_id": str(agent.id),
            "signing_key_id": str(key_id),
            "signing_key_algorithm": algorithm,
            "signing_private_key": private_key,
        },
        output_file,
    )


def revoke_agent_credential(session: Session, agent_id: UUID) -> None:
    """Revoke an agent token without revealing or recovering its plaintext value."""
    agent = session.get(Agent, agent_id)
    if agent is None:
        raise SystemExit("Agent not found.")
    if agent.revoked_at is None:
        agent.revoked_at = datetime.now(UTC)
        session.commit()
    print(str(agent.id))


def rotate_agent_credential(
    session: Session, agent_id: UUID, output_file: Path | None = None
) -> None:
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
    commit_secret_bundle(
        session, {"agent_id": str(agent.id), "token": token}, output_file
    )


if __name__ == "__main__":
    main()


def revoke_operator_credential(session: Session, operator_id: UUID) -> None:
    """Revoke an operator token and disable the identity; safe to repeat."""
    operator = session.get(Operator, operator_id)
    if operator is None:
        raise SystemExit("Operator not found.")
    if operator.revoked_at is None:
        operator.revoked_at = datetime.now(UTC)
        operator.is_active = False
        session.commit()
    print(str(operator.id))


def rotate_operator_credential(session: Session, operator_id: UUID) -> None:
    """Replace an active operator token and reveal the replacement exactly once."""
    operator = session.get(Operator, operator_id)
    if operator is None:
        raise SystemExit("Operator not found.")
    if not operator.is_active or operator.revoked_at is not None:
        raise SystemExit("Operator credential is inactive or revoked.")

    token = secrets.token_urlsafe(32)
    operator.token_hash = hash_token(token)
    session.commit()
    print(json.dumps({"operator_id": str(operator.id), "token": token}))
