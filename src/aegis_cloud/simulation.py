"""Isolated, in-memory response simulation; never executes production actions."""

from dataclasses import dataclass
from typing import Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from aegis_cloud.authorization import AuthorizationDenied, Permission
from aegis_cloud.db import get_db
from aegis_cloud.execution_gate import (
    AuditUnavailable,
    evaluate_response_dry_run,
)
from aegis_cloud.models import Agent, AuditRecord
from aegis_cloud.response_proposals import (
    ProposalNotFound,
    ResponseProposal,
)
from aegis_cloud.security import (
    AuthenticatedOperator,
    require_operator_permission,
)


class SandboxAgentState(BaseModel):
    """Minimal disposable state; contains no credentials or live ORM objects."""

    model_config = ConfigDict(frozen=True)

    agent_ref: UUID
    active: bool
    generation: int = 0


class SimulationResult(BaseModel):
    """Simulation evidence, explicitly not an execution receipt."""

    proposal_id: UUID
    incident_id: UUID
    agent_id: UUID
    simulation_id: UUID
    mode: Literal["isolated_simulation"] = "isolated_simulation"
    eligible: bool
    simulated: bool
    simulation_performed: Literal[True] = True
    production_execution_performed: Literal[False] = False
    audit_recorded: Literal[True] = True
    outcome: str
    state_before: SandboxAgentState | None
    state_after: SandboxAgentState | None


@dataclass(frozen=True)
class SimulationTransition:
    """Pure simulation output with no external side effects."""

    before: SandboxAgentState
    after: SandboxAgentState
    outcome: str


def simulate_allowlisted_action(
    action: str, state: SandboxAgentState
) -> SimulationTransition:
    """Apply one typed allowlisted action to a disposable immutable state."""
    if action != "agent.revoke":
        raise ValueError("Action is not allowlisted for isolated simulation.")
    if not state.active:
        raise ValueError("Sandbox agent is already inactive.")
    after = SandboxAgentState(
        agent_ref=state.agent_ref,
        active=False,
        generation=state.generation + 1,
    )
    return SimulationTransition(
        before=state,
        after=after,
        outcome="simulated_agent_revocation",
    )


def run_isolated_simulation(
    session: Session,
    operator: AuthenticatedOperator,
    proposal_id: UUID,
) -> SimulationResult:
    """Revalidate the dry-run gate, then simulate only against disposable state."""
    gate = evaluate_response_dry_run(session, operator, proposal_id)
    proposal = session.scalar(
        select(ResponseProposal).where(
            ResponseProposal.id == proposal_id,
            ResponseProposal.organization_id == operator.organization_id,
        )
    )
    if proposal is None:
        raise ProposalNotFound("Response proposal not found.")
    agent = session.scalar(
        select(Agent).where(
            Agent.id == proposal.agent_id,
            Agent.organization_id == operator.organization_id,
        )
    )

    simulation_id = uuid4()
    before = None
    after = None
    outcome = "blocked_by_dry_run_gate"
    simulated = False

    if gate.eligible and agent is not None and agent.revoked_at is None:
        # Copy only a boolean status into a fresh in-memory fixture. Never pass
        # the ORM Agent, its credentials, or a database session to the simulator.
        sandbox_state = SandboxAgentState(
            agent_ref=agent.id,
            active=True,
        )
        transition = simulate_allowlisted_action(proposal.action, sandbox_state)
        before = transition.before
        after = transition.after
        outcome = transition.outcome
        simulated = True

    audit = AuditRecord(
        organization_id=operator.organization_id,
        actor_type="operator",
        actor_id=operator.operator_id,
        action="response.execution.isolated_simulation",
        target_id=proposal.incident_id,
        details={
            "proposal_id": str(proposal.id),
            "agent_id": str(proposal.agent_id),
            "simulation_id": str(simulation_id),
            "mode": "isolated_simulation",
            "eligible": gate.eligible,
            "simulated": simulated,
            "production_execution_performed": False,
            "outcome": outcome,
            "state_before": before.model_dump(mode="json") if before else None,
            "state_after": after.model_dump(mode="json") if after else None,
        },
    )
    session.add(audit)
    try:
        session.commit()
    except SQLAlchemyError as exc:
        session.rollback()
        raise AuditUnavailable(
            "Simulation result could not be durably audited; fail closed."
        ) from exc

    return SimulationResult(
        proposal_id=proposal.id,
        incident_id=proposal.incident_id,
        agent_id=proposal.agent_id,
        simulation_id=simulation_id,
        eligible=gate.eligible,
        simulated=simulated,
        outcome=outcome,
        state_before=before,
        state_after=after,
    )


router = APIRouter(prefix="/v1", tags=["isolated response simulation"])


@router.post(
    "/response-proposals/{proposal_id}/simulate",
    response_model=SimulationResult,
)
def post_response_simulation(
    proposal_id: UUID,
    session: Session = Depends(get_db),  # noqa: B008
    operator: AuthenticatedOperator = Depends(  # noqa: B008
        require_operator_permission(Permission.REMEDIATION_APPROVE)  # noqa: B008
    ),
) -> SimulationResult:
    """Simulate an approved response in memory; never contact a live system."""
    try:
        return run_isolated_simulation(session, operator, proposal_id)
    except ProposalNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except AuthorizationDenied as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except AuditUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
