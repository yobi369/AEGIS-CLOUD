"""Tests for isolated, side-effect-free response simulation."""

from uuid import uuid4

import pytest

from aegis_cloud.models import AuditRecord
from aegis_cloud.response_proposals import (
    ProposalCreate,
    ProposalDecision,
    create_proposal,
    decide_proposal,
)
from aegis_cloud.security import AuthenticatedOperator
from aegis_cloud.simulation import (
    SandboxAgentState,
    run_isolated_simulation,
    simulate_allowlisted_action,
)
from test_execution_gate import _approved_proposal


def test_simulator_returns_new_state_without_mutating_input():
    original = SandboxAgentState(agent_ref=uuid4(), active=True)

    result = simulate_allowlisted_action("agent.revoke", original)

    assert result.before == original
    assert original.active is True
    assert result.after.active is False
    assert result.after.generation == 1
    assert result.outcome == "simulated_agent_revocation"


def test_simulator_rejects_non_allowlisted_actions():
    state = SandboxAgentState(agent_ref=uuid4(), active=True)

    with pytest.raises(ValueError, match="not allowlisted"):
        simulate_allowlisted_action("shell.execute", state)


def test_simulator_rejects_already_inactive_fixture():
    state = SandboxAgentState(agent_ref=uuid4(), active=False)

    with pytest.raises(ValueError, match="already inactive"):
        simulate_allowlisted_action("agent.revoke", state)


def test_isolated_simulation_is_audited_and_never_mutates_real_agent(db_session):
    incident, agent, proposal, approver = _approved_proposal(db_session)
    original_revocation_time = agent.revoked_at

    result = run_isolated_simulation(db_session, approver, proposal.id)

    db_session.refresh(agent)
    assert result.mode == "isolated_simulation"
    assert result.eligible is True
    assert result.simulated is True
    assert result.production_execution_performed is False
    assert result.state_before.active is True
    assert result.state_after.active is False
    assert agent.revoked_at == original_revocation_time is None

    audit = (
        db_session.query(AuditRecord)
        .filter_by(action="response.execution.isolated_simulation")
        .one()
    )
    assert audit.actor_id == approver.operator_id
    assert audit.target_id == incident.id
    assert audit.details["simulation_id"] == str(result.simulation_id)
    assert audit.details["production_execution_performed"] is False
    assert audit.details["state_after"]["active"] is False


def test_ineligible_proposal_is_not_simulated(db_session):
    from test_execution_gate import _records, _request

    incident, agent, proposer, _approver = _records(db_session)
    proposal = create_proposal(
        db_session, proposer, incident.id, _request(agent.id)
    )
    db_session.add(
        __import__("aegis_cloud.models", fromlist=["OrganizationMembership"])
        .OrganizationMembership(
            organization_id=proposer.organization_id,
            operator_id=proposer.operator_id,
            role="admin",
            is_active=True,
        )
    )
    db_session.commit()

    result = run_isolated_simulation(db_session, proposer, proposal.id)

    assert result.eligible is False
    assert result.simulated is False
    assert result.state_before is None
    assert result.state_after is None
    assert agent.revoked_at is None
    assert result.production_execution_performed is False
