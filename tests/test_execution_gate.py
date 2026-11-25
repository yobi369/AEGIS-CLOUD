"""Tests for the non-executing response eligibility gate."""

from datetime import timedelta
from uuid import uuid4

import pytest
from sqlalchemy.exc import SQLAlchemyError

from aegis_cloud.execution_gate import AuditUnavailable, evaluate_response_dry_run
from aegis_cloud.models import (
    Agent,
    AuditRecord,
    Incident,
    Operator,
    Organization,
    OrganizationMembership,
    utc_now,
)
from aegis_cloud.response_proposals import (
    ProposalCreate,
    ProposalDecision,
    ProposalNotFound,
    create_proposal,
    decide_proposal,
)
from aegis_cloud.security import AuthenticatedOperator


def _records(session):
    organization = Organization(name="Dry-run tenant")
    foreign_organization = Organization(name="Foreign tenant")
    proposer_record = Operator(
        email=f"{uuid4()}@example.test",
        display_name="Proposer",
        token_hash="a" * 64,
    )
    approver_record = Operator(
        email=f"{uuid4()}@example.test",
        display_name="Approver",
        token_hash="b" * 64,
    )
    session.add_all(
        [organization, foreign_organization, proposer_record, approver_record]
    )
    session.flush()
    incident = Incident(
        organization_id=organization.id,
        fingerprint="c" * 64,
        title="Test incident",
        summary="Investigation candidate",
        severity="medium",
        confidence="low",
        status="investigating",
        correlation_window_start=utc_now(),
        correlation_window_end=utc_now(),
        first_seen=utc_now(),
        last_seen=utc_now(),
    )
    agent = Agent(
        organization_id=organization.id,
        name="Target agent",
        token_hash="d" * 64,
    )
    session.add_all([incident, agent])
    session.commit()
    proposer = AuthenticatedOperator(proposer_record.id, organization.id, "admin")
    approver = AuthenticatedOperator(approver_record.id, organization.id, "admin")
    return incident, agent, proposer, approver


def _request(agent_id):
    return ProposalCreate(
        action="agent.revoke",
        agent_id=agent_id,
        rationale="Contain suspected compromised endpoint.",
    )


def _approved_proposal(session):
    incident, agent, proposer, approver = _records(session)
    session.add(
        OrganizationMembership(
            organization_id=proposer.organization_id,
            operator_id=approver.operator_id,
            role="admin",
            is_active=True,
        )
    )
    session.commit()
    proposal = create_proposal(session, proposer, incident.id, _request(agent.id))
    decide_proposal(
        session,
        approver,
        proposal.id,
        ProposalDecision(decision="approve", note="Approved after review."),
    )
    return incident, agent, proposal, approver


def test_eligible_dry_run_is_audited_and_never_revokes_agent(db_session):
    incident, agent, proposal, approver = _approved_proposal(db_session)

    result = evaluate_response_dry_run(db_session, approver, proposal.id)

    assert result.mode == "dry_run"
    assert result.eligible is True
    assert result.execution_performed is False
    assert result.audit_recorded is True
    assert all(check.passed for check in result.checks)
    assert agent.revoked_at is None
    audit = (
        db_session.query(AuditRecord)
        .filter_by(action="response.execution.dry_run_evaluated")
        .one()
    )
    assert audit.actor_id == approver.operator_id
    assert audit.target_id == incident.id
    assert audit.details["eligible"] is True
    assert audit.details["execution_performed"] is False


def test_unapproved_proposal_is_ineligible_and_does_not_execute(db_session):
    incident, agent, proposer, _approver = _records(db_session)
    proposal = create_proposal(
        db_session, proposer, incident.id, _request(agent.id)
    )

    result = evaluate_response_dry_run(db_session, proposer, proposal.id)

    assert result.eligible is False
    assert not next(
        check for check in result.checks if check.name == "proposal_approved"
    ).passed
    assert agent.revoked_at is None


def test_approved_proposal_that_expires_before_dry_run_is_blocked(db_session):
    _incident, agent, proposal, approver = _approved_proposal(db_session)
    proposal.expires_at = utc_now() - timedelta(minutes=1)
    db_session.commit()

    result = evaluate_response_dry_run(db_session, approver, proposal.id)

    assert result.eligible is False
    assert not next(
        check for check in result.checks if check.name == "proposal_not_expired"
    ).passed
    assert agent.revoked_at is None


def test_dry_run_rechecks_approver_membership_and_revocation(db_session):
    _incident, agent, proposal, approver = _approved_proposal(db_session)
    persisted_approver = db_session.get(Operator, approver.operator_id)
    persisted_approver.is_active = False
    db_session.commit()

    result = evaluate_response_dry_run(db_session, approver, proposal.id)

    assert result.eligible is False
    assert not next(
        check for check in result.checks if check.name == "proposal_approved"
    ).passed
    assert agent.revoked_at is None


def test_dry_run_blocks_agent_that_was_revoked_after_approval(db_session):
    _incident, agent, proposal, approver = _approved_proposal(db_session)
    agent.revoked_at = utc_now()
    db_session.commit()

    result = evaluate_response_dry_run(db_session, approver, proposal.id)

    assert result.eligible is False
    assert not next(
        check for check in result.checks if check.name == "target_agent_active"
    ).passed


def test_dry_run_hides_cross_tenant_proposals(db_session):
    _incident, _agent, _proposal, _approver = _approved_proposal(db_session)
    foreign_operator = AuthenticatedOperator(uuid4(), uuid4(), "admin")

    with pytest.raises(ProposalNotFound):
        evaluate_response_dry_run(db_session, foreign_operator, uuid4())


def test_audit_write_failure_fails_closed(db_session, monkeypatch):
    _incident, agent, proposal, approver = _approved_proposal(db_session)

    def fail_commit():
        raise SQLAlchemyError("simulated audit persistence failure")

    monkeypatch.setattr(db_session, "commit", fail_commit)

    with pytest.raises(AuditUnavailable):
        evaluate_response_dry_run(db_session, approver, proposal.id)

    assert agent.revoked_at is None


def test_approval_without_durable_audit_evidence_is_blocked(db_session):
    incident, agent, _proposer, approver = _records(db_session)
    db_session.add(
        OrganizationMembership(
            organization_id=approver.organization_id,
            operator_id=approver.operator_id,
            role="admin",
            is_active=True,
        )
    )
    db_session.commit()
    proposal = create_proposal(
        db_session,
        _proposer,
        incident.id,
        _request(agent.id),
    )
    proposal.status = "approved"
    proposal.decided_by = approver.operator_id
    proposal.decided_at = utc_now()
    db_session.commit()

    result = evaluate_response_dry_run(db_session, approver, proposal.id)

    assert result.eligible is False
    assert not next(
        check for check in result.checks if check.name == "proposal_approved"
    ).passed
    assert agent.revoked_at is None


def test_dry_run_rechecks_evaluating_operators_current_membership(db_session):
    _incident, agent, proposal, _approver = _approved_proposal(db_session)
    evaluator_record = Operator(
        email=f"{uuid4()}@example.test",
        display_name="Evaluator",
        token_hash="e" * 64,
    )
    db_session.add(evaluator_record)
    db_session.flush()
    membership = OrganizationMembership(
        organization_id=proposal.organization_id,
        operator_id=evaluator_record.id,
        role="admin",
        is_active=True,
    )
    db_session.add(membership)
    db_session.commit()
    evaluator = AuthenticatedOperator(
        evaluator_record.id, proposal.organization_id, "admin"
    )

    membership.is_active = False
    db_session.commit()

    result = evaluate_response_dry_run(db_session, evaluator, proposal.id)

    assert result.eligible is False
    assert not next(
        check for check in result.checks if check.name == "current_operator_policy"
    ).passed
    assert agent.revoked_at is None
