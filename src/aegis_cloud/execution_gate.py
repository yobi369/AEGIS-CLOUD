"""Fail-closed dry-run gate for approved response proposals.

This module evaluates whether a proposal is eligible for a future executor.
It deliberately contains no executor and performs no production-impacting action.
"""

from datetime import UTC, datetime
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from aegis_cloud.authorization import (
    AuthorizationDenied,
    Permission,
    has_permission,
    require_permission,
)
from aegis_cloud.db import get_db
from aegis_cloud.models import (
    Agent,
    AuditRecord,
    Incident,
    Operator,
    OrganizationMembership,
)
from aegis_cloud.response_proposals import (
    ProposalNotFound,
    ResponseProposal,
)
from aegis_cloud.security import (
    AuthenticatedOperator,
    require_operator_permission,
)


class GateCheck(BaseModel):
    """One deterministic preflight result."""

    name: str
    passed: bool
    detail: str


class DryRunResult(BaseModel):
    """A recorded eligibility evaluation; never an execution receipt."""

    proposal_id: UUID
    incident_id: UUID
    agent_id: UUID
    mode: Literal["dry_run"] = "dry_run"
    eligible: bool
    execution_performed: Literal[False] = False
    audit_recorded: Literal[True] = True
    evaluated_at: datetime
    checks: list[GateCheck]


class AuditUnavailable(Exception):
    """The gate could not durably record its evaluation."""


def _check(name: str, passed: bool, detail: str) -> GateCheck:
    return GateCheck(name=name, passed=passed, detail=detail)


def evaluate_response_dry_run(
    session: Session,
    operator: AuthenticatedOperator,
    proposal_id: UUID,
) -> DryRunResult:
    """Evaluate every execution precondition and durably audit the dry-run result."""
    try:
        require_permission(operator.role, Permission.REMEDIATION_APPROVE)
        require_permission(operator.role, Permission.AGENT_REVOKE)
    except AuthorizationDenied:
        raise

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

    now = datetime.now(UTC)
    incident = session.scalar(
        select(Incident)
        .where(
            Incident.id == proposal.incident_id,
            Incident.organization_id == operator.organization_id,
        )
        .with_for_update()
    )
    agent = session.scalar(
        select(Agent)
        .where(
            Agent.id == proposal.agent_id,
            Agent.organization_id == operator.organization_id,
        )
        .with_for_update()
    )

    evaluating_operator = session.get(Operator, operator.operator_id)
    evaluating_membership = session.scalar(
        select(OrganizationMembership).where(
            OrganizationMembership.operator_id == operator.operator_id,
            OrganizationMembership.organization_id == operator.organization_id,
            OrganizationMembership.is_active.is_(True),
        )
    )
    evaluating_operator_authorized = (
        evaluating_operator is not None
        and evaluating_operator.is_active
        and evaluating_operator.revoked_at is None
        and evaluating_membership is not None
        and evaluating_membership.role == operator.role
        and has_permission(
            evaluating_membership.role, Permission.REMEDIATION_APPROVE
        )
        and has_permission(evaluating_membership.role, Permission.AGENT_REVOKE)
    )
    approver = (
        session.get(Operator, proposal.decided_by)
        if proposal.decided_by is not None
        else None
    )
    approver_membership = None
    if approver is not None:
        approver_membership = session.scalar(
            select(OrganizationMembership).where(
                OrganizationMembership.operator_id == approver.id,
                OrganizationMembership.organization_id == operator.organization_id,
                OrganizationMembership.is_active.is_(True),
            )
        )

    approval_audit_records = (
        session.scalars(
            select(AuditRecord).where(
                AuditRecord.organization_id == operator.organization_id,
                AuditRecord.actor_type == "operator",
                AuditRecord.actor_id == proposal.decided_by,
                AuditRecord.action == "response.proposal.approved",
                AuditRecord.target_id == proposal.incident_id,
            )
        ).all()
        if proposal.decided_by is not None
        else []
    )
    approval_audited = any(
        record.details.get("proposal_id") == str(proposal.id)
        and record.details.get("execution_performed") is False
        for record in approval_audit_records
    )
    approval_valid = (
        proposal.status == "approved"
        and proposal.decided_at is not None
        and proposal.decided_by is not None
        and proposal.decided_by != proposal.requested_by
        and approval_audited
        and approver is not None
        and approver.is_active
        and approver.revoked_at is None
        and approver_membership is not None
        and has_permission(
            approver_membership.role, Permission.REMEDIATION_APPROVE
        )
    )
    expiry = proposal.expires_at
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=UTC)
    not_expired = expiry > now
    action_allowed = (
        proposal.action == "agent.revoke"
        and has_permission(operator.role, Permission.AGENT_REVOKE)
    )
    checks = [
        _check(
            "proposal_approved",
            approval_valid,
            "A distinct, currently active authorized operator must have approved the proposal.",
        ),
        _check(
            "proposal_not_expired",
            not_expired,
            "The proposal must still be within its approval expiry window.",
        ),
        _check(
            "tenant_scope",
            incident is not None and agent is not None,
            "The incident and target agent must both belong to the authenticated organization.",
        ),
        _check(
            "incident_state",
            incident is not None and incident.status != "resolved",
            "The linked incident must still be open or under investigation.",
        ),
        _check(
            "target_agent_active",
            agent is not None and agent.revoked_at is None,
            "The target agent must still exist and be active in this organization.",
        ),
        _check(
            "action_allowlist",
            action_allowed,
            "Only the explicitly allowlisted agent.revoke action is eligible.",
        ),
        _check(
            "current_operator_policy",
            evaluating_operator_authorized,
            "The evaluating operator must remain active with current membership "
            "and both required permissions.",
        ),
    ]
    eligible = all(item.passed for item in checks)
    audit = AuditRecord(
        organization_id=operator.organization_id,
        actor_type="operator",
        actor_id=operator.operator_id,
        action="response.execution.dry_run_evaluated",
        target_id=proposal.incident_id,
        details={
            "proposal_id": str(proposal.id),
            "agent_id": str(proposal.agent_id),
            "action": proposal.action,
            "mode": "dry_run",
            "eligible": eligible,
            "execution_performed": False,
            "checks": [item.model_dump() for item in checks],
        },
    )
    session.add(audit)
    try:
        session.commit()
    except SQLAlchemyError as exc:
        session.rollback()
        raise AuditUnavailable(
            "Dry-run evaluation could not be durably audited; fail closed."
        ) from exc

    return DryRunResult(
        proposal_id=proposal.id,
        incident_id=proposal.incident_id,
        agent_id=proposal.agent_id,
        eligible=eligible,
        evaluated_at=now,
        checks=checks,
    )


router = APIRouter(prefix="/v1", tags=["response execution safety"])


@router.post(
    "/response-proposals/{proposal_id}/dry-run",
    response_model=DryRunResult,
)
def post_response_dry_run(
    proposal_id: UUID,
    session: Session = Depends(get_db),  # noqa: B008
    operator: AuthenticatedOperator = Depends(  # noqa: B008
        require_operator_permission(Permission.REMEDIATION_APPROVE)  # noqa: B008
    ),
) -> DryRunResult:
    """Run a non-executing, audited eligibility preflight."""
    try:
        return evaluate_response_dry_run(session, operator, proposal_id)
    except ProposalNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except AuthorizationDenied as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except AuditUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
