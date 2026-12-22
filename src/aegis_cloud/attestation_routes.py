"""Authenticated API for requesting device-attestation challenges."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy.orm import Session

from aegis_cloud.attestation_challenges import issue_attestation_challenge
from aegis_cloud.db import get_db
from aegis_cloud.models import AuditRecord
from aegis_cloud.rate_limits import enforce_attestation_challenge_quota
from aegis_cloud.security import AuthenticatedAgent

router = APIRouter(prefix="/v1/attestation", tags=["agent-attestation"])


class AttestationChallengeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    purpose: Literal["device_enrollment", "signing_key_rotation"]


class AttestationChallengeResponse(BaseModel):
    challenge_id: UUID
    challenge: str
    purpose: Literal["device_enrollment", "signing_key_rotation"]
    expires_at: datetime


@router.post(
    "/challenges",
    response_model=AttestationChallengeResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_attestation_challenge(
    request: AttestationChallengeRequest,
    session: Session = Depends(get_db),  # noqa: B008
    agent: AuthenticatedAgent = Depends(enforce_attestation_challenge_quota),  # noqa: B008
) -> AttestationChallengeResponse:
    """Issue a short-lived challenge and audit it in the same transaction."""
    challenge_id, challenge, expires_at = issue_attestation_challenge(
        session, agent_id=agent.agent_id, purpose=request.purpose
    )
    session.add(
        AuditRecord(
            organization_id=agent.organization_id,
            actor_type="agent",
            actor_id=agent.agent_id,
            action="attestation.challenge.issued",
            target_id=challenge_id,
            details={
                "purpose": request.purpose,
                "expires_at": expires_at.isoformat(),
            },
        )
    )
    session.commit()
    return AttestationChallengeResponse(
        challenge_id=challenge_id,
        challenge=challenge,
        purpose=request.purpose,
        expires_at=expires_at,
    )
