"""Tests for the non-executing response eligibility gate."""

from datetime import timedelta
from uuid import uuid4

import pytest
from sqlalchemy.exc import SQLAlchemyError

from aegis_cloud.execution_gate import (
    AuditUnavailable,
    evaluate_response_dry_run,
)
from aegis_cloud.models import (
    Agent,
    AuditRecord,
    Operator,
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

from test_response_proposals import setup_records, proposal_request


def _approved_proposal(session):
    incident, agent, _foreign, proposer, approver = setup_records(session)
    session.add(
        OrganizationMembership(
            organization_id=proposer.organization_id,
            operator_id=approver.operator_id,
            role="admin",
            is_active=True,
        )
    )
    session.commit()
    proposal = create_proposal(
        session,
        proposer,
        incident.id,
        proposal_request(agent.id),
    )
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
    incident, agent, _foreign, proposer, _approver = setup_records(db_session)
    proposal = create_proposal(
        db_session,
        proposer,
        incident.id,
        proposal_request(agent.id),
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
    _incident, _agent, _proposal, approver = _approved_proposal(db_session)
    foreign_operator = AuthenticatedOperator(
        uuid4(), uuid4(), "admin"
    )

    with pytest.raises(ProposalNotFound):
        evaluate_response_dry_run(
            db_session, foreign_operator, uuid4()
        )


def test_audit_write_failure_fails_closed(db_session, monkeypatch):
    _incident, agent, proposal, approver = _approved_proposal(db_session)

    def fail_commit():
        raise SQLAlchemyError("simulated audit persistence failure")

    monkeypatch.setattr(db_session, "commit", fail_commit)

    with pytest.raises(AuditUnavailable):
        evaluate_response_dry_run(db_session, approver, proposal.id)

    assert agent.revoked_at is None
