"""Credential issuance and authentication helpers for agents and operators."""

import hashlib
import secrets
from dataclasses import dataclass
from uuid import UUID

from fastapi import Depends, Header, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis_cloud.authorization import AuthorizationDenied, Permission, require_permission
from aegis_cloud.db import get_db
from aegis_cloud.models import Agent, Operator, Organization, OrganizationMembership

bearer_scheme = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class AuthenticatedAgent:
    """Verified workload identity; tenant identity is derived from the database."""

    agent_id: UUID
    organization_id: UUID


@dataclass(frozen=True)
class AuthenticatedOperator:
    """Verified human identity and role within one explicitly selected tenant."""

    operator_id: UUID
    organization_id: UUID
    role: str


def hash_token(token: str) -> str:
    """Hash a high-entropy bearer token before it is persisted."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def issue_agent_token(
    session: Session, *, organization_id: UUID, name: str
) -> tuple[Agent, str]:
    """Create an agent credential. The plaintext token is returned exactly once."""
    token = secrets.token_urlsafe(32)
    agent = Agent(
        organization_id=organization_id,
        name=name,
        token_hash=hash_token(token),
    )
    session.add(agent)
    session.flush()
    return agent, token


def authenticate_agent(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),  # noqa: B008
    session: Session = Depends(get_db),  # noqa: B008
) -> AuthenticatedAgent:
    """Resolve an active agent and organization from a hashed bearer credential."""
    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Valid agent credentials required",
        headers={"WWW-Authenticate": "Bearer"},
    )
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise unauthorized

    agent = session.scalar(
        select(Agent).where(
            Agent.token_hash == hash_token(credentials.credentials),
            Agent.revoked_at.is_(None),
        )
    )
    if agent is None:
        raise unauthorized

    organization = session.get(Organization, agent.organization_id)
    if organization is None or not organization.is_active:
        raise unauthorized

    return AuthenticatedAgent(
        agent_id=agent.id,
        organization_id=agent.organization_id,
    )


def resolve_operator(
    session: Session, token: str, organization_id: UUID
) -> AuthenticatedOperator:
    """Authenticate an operator and prove active membership in the selected tenant."""
    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Valid operator credentials required",
        headers={"WWW-Authenticate": "Bearer"},
    )
    operator = session.scalar(
        select(Operator).where(
            Operator.token_hash == hash_token(token),
            Operator.is_active.is_(True),
            Operator.revoked_at.is_(None),
        )
    )
    if operator is None:
        raise unauthorized

    organization = session.get(Organization, organization_id)
    membership = session.scalar(
        select(OrganizationMembership).where(
            OrganizationMembership.operator_id == operator.id,
            OrganizationMembership.organization_id == organization_id,
            OrganizationMembership.is_active.is_(True),
        )
    )
    if organization is None or not organization.is_active or membership is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Active membership in the selected organization is required",
        )

    return AuthenticatedOperator(
        operator_id=operator.id,
        organization_id=organization_id,
        role=membership.role,
    )


def authenticate_operator(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),  # noqa: B008
    organization_id: UUID = Header(alias="X-AEGIS-Organization"),  # noqa: B008
    session: Session = Depends(get_db),  # noqa: B008
) -> AuthenticatedOperator:
    """Authenticate a human token against an explicitly selected active membership."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Valid operator credentials required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return resolve_operator(session, credentials.credentials, organization_id)


def require_operator_permission(permission: Permission | str):
    """Build a FastAPI dependency enforcing a permission on verified membership."""

    def dependency(
        operator: AuthenticatedOperator = Depends(authenticate_operator),  # noqa: B008
    ) -> AuthenticatedOperator:
        try:
            require_permission(operator.role, permission)
        except AuthorizationDenied as exc:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Operator is not authorized for this action",
            ) from exc
        return operator

    return dependency
