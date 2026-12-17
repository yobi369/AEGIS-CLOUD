"""Human-governed response proposals; approval never executes an action."""

from datetime import UTC, datetime, timedelta
from typing import Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    String,
    UniqueConstraint,
    Uuid,
    select,
)
from sqlalchemy.orm import Mapped, Session, mapped_column

from aegis_cloud.authorization import Permission, require_permission
from aegis_cloud.db import get_db
from aegis_cloud.models import Agent, AuditRecord, Base, Incident
from aegis_cloud.security import AuthenticatedOperator, require_operator_permission


class ResponseProposal(Base):
    """Tenant-bound request for one explicitly allowlisted response action."""

    __tablename__ = "response_proposals"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "incident_id"],
            ["incidents.organization_id", "incidents.id"],
            ondelete="CASCADE",
            name="fk_proposal_incident_tenant",
        ),
        ForeignKeyConstraint(
            ["organization_id", "agent_id"],
            ["agents.organization_id", "agents.id"],
            ondelete="CASCADE",
            name="fk_proposal_agent_tenant",
        ),
        ForeignKeyConstraint(
            ["requested_by"],
            ["operators.id"],
            ondelete="RESTRICT",
            name="fk_proposal_requester",
        ),
        ForeignKeyConstraint(
            ["decided_by"],
            ["operators.id"],
            ondelete="SET NULL",
            name="fk_proposal_decider",
        ),
        CheckConstraint("action = 'agent.revoke'", name="ck_proposal_action"),
        CheckConstraint(
            "status IN ('proposed', 'approved', 'rejected', 'expired')",
            name="ck_proposal_status",
        ),
        UniqueConstraint("organization_id", "id", name="uq_proposal_org_id"),
        UniqueConstraint("request_id", name="uq_response_proposals_request_id"),
        Index("ix_proposals_org_incident", "organization_id", "incident_id"),
        Index(
            "ix_proposals_org_status_expiry",
            "organization_id",
            "status",
            "expires_at",
        ),
    )

    id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid4
    )
    organization_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    incident_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    agent_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    action: Mapped[str] = mapped_column(String(40), nullable=False)
    request_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False, default=uuid4)
    policy_version: Mapped[str] = mapped_column(String(80), nullable=False, default="policy-v1")
    rationale: Mapped[str] = mapped_column(String(1000), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="proposed")
    requested_by: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    decided_by: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), nullable=True
    )
    decided_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    decision_note: Mapped[str | None] = mapped_column(String(2000), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )


class ProposalCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: Literal["agent.revoke"]
    agent_id: UUID
    rationale: str = Field(min_length=10, max_length=1000)
    expires_in_minutes: int = Field(default=60, ge=1, le=240)


class ProposalDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: Literal["approve", "reject"]
    note: str | None = Field(default=None, max_length=2000)


class ProposalRead(BaseModel):
    proposal_id: UUID
    request_id: UUID
    policy_version: str
    incident_id: UUID
    agent_id: UUID
    action: Literal["agent.revoke"]
    rationale: str
    status: Literal["proposed", "approved", "rejected", "expired"]
    requested_by: UUID
    expires_at: datetime
    decided_by: UUID | None
    decided_at: datetime | None
    decision_note: str | None
    created_at: datetime


class ProposalPage(BaseModel):
    items: list[ProposalRead]
    total: int


class ProposalNotFound(Exception):
    """A proposal or parent resource is outside the authenticated tenant."""


class ProposalConflict(Exception):
    """A proposal is no longer eligible for the requested transition."""


class ProposalExpired(Exception):
    """A proposal expired before a decision could be recorded."""


def _read(proposal: ResponseProposal) -> ProposalRead:
    return ProposalRead(
        proposal_id=proposal.id,
        request_id=proposal.request_id,
        policy_version=proposal.policy_version,
        incident_id=proposal.incident_id,
        agent_id=proposal.agent_id,
        action=proposal.action,
        rationale=proposal.rationale,
        status=proposal.status,
        requested_by=proposal.requested_by,
        expires_at=proposal.expires_at,
        decided_by=proposal.decided_by,
        decided_at=proposal.decided_at,
        decision_note=proposal.decision_note,
        created_at=proposal.created_at,
    )


def _audit(
    session: Session,
    operator: AuthenticatedOperator,
    proposal: ResponseProposal,
    action: str,
    *,
    note: str | None = None,
) -> None:
    session.add(
        AuditRecord(
            organization_id=operator.organization_id,
            actor_type="operator",
            actor_id=operator.operator_id,
            action=action,
            target_id=proposal.incident_id,
            details={
                "proposal_id": str(proposal.id),
                "agent_id": str(proposal.agent_id),
                "action": proposal.action,
                "execution_performed": False,
                "note": note,
            },
        )
    )


def create_proposal(
    session: Session,
    operator: AuthenticatedOperator,
    incident_id: UUID,
    request: ProposalCreate,
) -> ResponseProposal:
    """Persist a bounded proposal and audit it; never perform the action."""
    require_permission(operator.role, Permission.INCIDENT_MANAGE)
    incident = session.scalar(
        select(Incident).where(
            Incident.id == incident_id,
            Incident.organization_id == operator.organization_id,
        )
    )
    if incident is None:
        raise ProposalNotFound("Incident not found.")
    if incident.status == "resolved":
        raise ProposalConflict("Resolved incidents cannot receive proposals.")

    agent = session.scalar(
        select(Agent).where(
            Agent.id == request.agent_id,
            Agent.organization_id == operator.organization_id,
            Agent.revoked_at.is_(None),
        )
    )
    if agent is None:
        raise ProposalNotFound(
            "Active target agent not found in this organization."
        )

    now = datetime.now(UTC)
    proposal = ResponseProposal(
        organization_id=operator.organization_id,
        incident_id=incident.id,
        agent_id=agent.id,
        action=request.action,
        rationale=request.rationale,
        status="proposed",
        requested_by=operator.operator_id,
        expires_at=now + timedelta(minutes=request.expires_in_minutes),
        created_at=now,
    )
    session.add(proposal)
    session.flush()
    _audit(session, operator, proposal, "response.proposal.created")
    try:
        session.commit()
    except Exception:
        session.rollback()
        raise
    return proposal


def list_proposals(
    session: Session,
    operator: AuthenticatedOperator,
    incident_id: UUID,
) -> tuple[list[ResponseProposal], int]:
    """List proposals only after verifying the parent incident's tenant."""
    require_permission(operator.role, Permission.INCIDENT_READ)
    incident = session.scalar(
        select(Incident.id).where(
            Incident.id == incident_id,
            Incident.organization_id == operator.organization_id,
        )
    )
    if incident is None:
        raise ProposalNotFound("Incident not found.")

    items = list(
        session.scalars(
            select(ResponseProposal)
            .where(
                ResponseProposal.organization_id == operator.organization_id,
                ResponseProposal.incident_id == incident_id,
            )
            .order_by(
                ResponseProposal.created_at.desc(),
                ResponseProposal.id.desc(),
            )
        )
    )
    return items, len(items)


def decide_proposal(
    session: Session,
    operator: AuthenticatedOperator,
    proposal_id: UUID,
    request: ProposalDecision,
) -> ResponseProposal:
    """Record a separate human decision; approval is not execution."""
    require_permission(operator.role, Permission.REMEDIATION_APPROVE)
    proposal = session.scalar(
        select(ResponseProposal)
        .where(
            ResponseProposal.id == proposal_id,
            ResponseProposal.organization_id == operator.organization_id,
        )
        .with_for_update()
    )
    if proposal is None:
        raise ProposalNotFound("Response proposal not found.")
    if proposal.status != "proposed":
        raise ProposalConflict("Only proposed responses can receive a decision.")
    if proposal.requested_by == operator.operator_id:
        raise ProposalConflict("A different operator must decide this proposal.")

    now = datetime.now(UTC)
    expiry = proposal.expires_at
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=UTC)
    if expiry <= now:
        proposal.status = "expired"
        proposal.decided_at = now
        _audit(
            session,
            operator,
            proposal,
            "response.proposal.expired",
        )
        try:
            session.commit()
        except Exception:
            session.rollback()
            raise
        raise ProposalExpired("Response proposal has expired.")

    proposal.status = (
        "approved" if request.decision == "approve" else "rejected"
    )
    proposal.decided_by = operator.operator_id
    proposal.decided_at = now
    proposal.decision_note = request.note
    audit_action = (
        "response.proposal.approved"
        if request.decision == "approve"
        else "response.proposal.rejected"
    )
    _audit(
        session,
        operator,
        proposal,
        audit_action,
        note=request.note,
    )
    try:
        session.commit()
    except Exception:
        session.rollback()
        raise
    return proposal


router = APIRouter(prefix="/v1", tags=["response proposals"])


@router.post(
    "/incidents/{incident_id}/response-proposals",
    response_model=ProposalRead,
    status_code=201,
)
def post_proposal(
    incident_id: UUID,
    request: ProposalCreate,
    session: Session = Depends(get_db),  # noqa: B008
    operator: AuthenticatedOperator = Depends(  # noqa: B008
        require_operator_permission(Permission.INCIDENT_MANAGE)  # noqa: B008
    ),
) -> ProposalRead:
    try:
        proposal = create_proposal(session, operator, incident_id, request)
    except ProposalNotFound as exc:
        raise HTTPException(404, str(exc)) from exc
    except ProposalConflict as exc:
        raise HTTPException(409, str(exc)) from exc
    return _read(proposal)


@router.get(
    "/incidents/{incident_id}/response-proposals",
    response_model=ProposalPage,
)
def get_proposals(
    incident_id: UUID,
    session: Session = Depends(get_db),  # noqa: B008
    operator: AuthenticatedOperator = Depends(  # noqa: B008
        require_operator_permission(Permission.INCIDENT_READ)  # noqa: B008
    ),
) -> ProposalPage:
    try:
        items, total = list_proposals(session, operator, incident_id)
    except ProposalNotFound as exc:
        raise HTTPException(404, str(exc)) from exc
    return ProposalPage(items=[_read(item) for item in items], total=total)


@router.post(
    "/response-proposals/{proposal_id}/decision",
    response_model=ProposalRead,
)
def post_decision(
    proposal_id: UUID,
    request: ProposalDecision,
    session: Session = Depends(get_db),  # noqa: B008
    operator: AuthenticatedOperator = Depends(  # noqa: B008
        require_operator_permission(Permission.REMEDIATION_APPROVE)  # noqa: B008
    ),
) -> ProposalRead:
    try:
        proposal = decide_proposal(session, operator, proposal_id, request)
    except ProposalNotFound as exc:
        raise HTTPException(404, str(exc)) from exc
    except (ProposalConflict, ProposalExpired) as exc:
        raise HTTPException(409, str(exc)) from exc
    return _read(proposal)
