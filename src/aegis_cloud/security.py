"""Agent credential issuance and authentication helpers."""
import hashlib
import secrets
from dataclasses import dataclass
from uuid import UUID
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session
from aegis_cloud.db import get_db
from aegis_cloud.models import Agent, Organization

bearer_scheme = HTTPBearer(auto_error=False)

@dataclass(frozen=True)
class AuthenticatedAgent:
    """Verified workload identity; tenant identity is derived from the database."""
    agent_id: UUID
    organization_id: UUID

def hash_token(token: str) -> str:
    """Hash a high-entropy bearer token before it is persisted."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()

def issue_agent_token(session: Session, *, organization_id: UUID, name: str) -> tuple[Agent, str]:
    """Create an agent credential. The plaintext token is returned exactly once."""
    token = secrets.token_urlsafe(32)
    agent = Agent(organization_id=organization_id, name=name, token_hash=hash_token(token))
    session.add(agent)
    session.flush()
    return agent, token

def authenticate_agent(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    session: Session = Depends(get_db),
) -> AuthenticatedAgent:
    """Resolve an active agent and organization from a hashed bearer credential."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Valid agent credentials required", headers={"WWW-Authenticate": "Bearer"})
    agent = session.scalar(select(Agent).where(Agent.token_hash == hash_token(credentials.credentials), Agent.revoked_at.is_(None)))
    if agent is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Valid agent credentials required", headers={"WWW-Authenticate": "Bearer"})
    organization = session.get(Organization, agent.organization_id)
    if organization is None or not organization.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Valid agent credentials required", headers={"WWW-Authenticate": "Bearer"})
    return AuthenticatedAgent(agent_id=agent.id, organization_id=agent.organization_id)
