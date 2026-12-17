"""Coverage for bounded response proposal governance."""

from datetime import timedelta
from uuid import uuid4

import pytest

from aegis_cloud.authorization import AuthorizationDenied
from aegis_cloud.broker_admission import SqlApprovedProposalVerifier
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
    ProposalConflict,
    ProposalCreate,
    ProposalDecision,
    ProposalExpired,
    ProposalNotFound,
    create_proposal,
    decide_proposal,
    list_proposals,
)
from aegis_cloud.security import AuthenticatedOperator


def setup_records(session):
    org = Organization(name="Proposal tenant")
    other_org = Organization(name="Other tenant")
    proposer = Operator(
        email=f"{uuid4()}@example.test",
        display_name="Proposer",
        token_hash="a" * 64,
    )
    approver = Operator(
        email=f"{uuid4()}@example.test",
        display_name="Approver",
        token_hash="b" * 64,
    )
    session.add_all([org, other_org, proposer, approver])
    session.flush()
    incident = Incident(
        organization_id=org.id,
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
        organization_id=org.id,
        name="Tenant agent",
        token_hash="d" * 64,
    )
    foreign_agent = Agent(
        organization_id=other_org.id,
        name="Foreign agent",
        token_hash="e" * 64,
    )
    session.add_all([incident, agent, foreign_agent])
    session.commit()
    proposer_identity = AuthenticatedOperator(
        proposer.id, org.id, "admin"
    )
    approver_identity = AuthenticatedOperator(
        approver.id, org.id, "admin"
    )
    return incident, agent, foreign_agent, proposer_identity, approver_identity


def proposal_request(agent_id):
    return ProposalCreate(
        action="agent.revoke",
        agent_id=agent_id,
        rationale="Contain suspected compromised endpoint.",
    )


def test_proposal_requires_distinct_approver_and_does_not_execute(db_session):
    incident, agent, _foreign, proposer, approver = setup_records(db_session)
    proposal = create_proposal(
        db_session, proposer, incident.id, proposal_request(agent.id)
    )
    with pytest.raises(ProposalConflict):
        decide_proposal(
            db_session,
            proposer,
            proposal.id,
            ProposalDecision(decision="approve"),
        )
    decided = decide_proposal(
        db_session,
        approver,
        proposal.id,
        ProposalDecision(
            decision="approve",
            note="Approved for a separately controlled execution stage.",
        ),
    )
    assert decided.status == "approved"
    assert decided.decided_by == approver.operator_id
    assert agent.revoked_at is None
    audit = (
        db_session.query(AuditRecord)
        .filter_by(target_id=incident.id)
        .all()
    )
    assert {item.action for item in audit} == {
        "response.proposal.created",
        "response.proposal.approved",
    }
    assert all(item.details["execution_performed"] is False for item in audit)


def test_proposal_rejects_cross_tenant_target_and_reads_are_scoped(db_session):
    incident, _agent, foreign_agent, proposer, _approver = setup_records(
        db_session
    )
    with pytest.raises(ProposalNotFound):
        create_proposal(
            db_session,
            proposer,
            incident.id,
            proposal_request(foreign_agent.id),
        )
    foreign_identity = AuthenticatedOperator(uuid4(), uuid4(), "admin")
    with pytest.raises(ProposalNotFound):
        list_proposals(db_session, foreign_identity, incident.id)


def test_expired_proposal_cannot_be_approved(db_session):
    incident, agent, _foreign, proposer, approver = setup_records(db_session)
    proposal = create_proposal(
        db_session, proposer, incident.id, proposal_request(agent.id)
    )
    proposal.expires_at = utc_now() - timedelta(minutes=1)
    db_session.commit()
    with pytest.raises(ProposalExpired):
        decide_proposal(
            db_session,
            approver,
            proposal.id,
            ProposalDecision(decision="approve"),
        )
    assert proposal.status == "expired"
    assert agent.revoked_at is None



def test_expiry_audit_identifies_operator_who_triggered_expiry(db_session):
    incident, agent, _foreign, proposer, approver = setup_records(db_session)
    proposal = create_proposal(
        db_session, proposer, incident.id, proposal_request(agent.id)
    )
    proposal.expires_at = utc_now() - timedelta(minutes=1)
    db_session.commit()

    with pytest.raises(ProposalExpired):
        decide_proposal(
            db_session,
            approver,
            proposal.id,
            ProposalDecision(decision="approve"),
        )

    audit = (
        db_session.query(AuditRecord)
        .filter_by(action="response.proposal.expired")
        .one()
    )
    assert audit.actor_type == "operator"
    assert audit.actor_id == approver.operator_id
    assert audit.target_id == incident.id
    assert audit.details["execution_performed"] is False


def test_security_operator_cannot_approve_proposal(db_session):
    incident, agent, _foreign, proposer, _approver = setup_records(db_session)
    proposal = create_proposal(
        db_session, proposer, incident.id, proposal_request(agent.id)
    )
    security_operator = AuthenticatedOperator(
        uuid4(), proposer.organization_id, "security_operator"
    )

    with pytest.raises(AuthorizationDenied):
        decide_proposal(
            db_session,
            security_operator,
            proposal.id,
            ProposalDecision(decision="approve"),
        )

    assert proposal.status == "proposed"
    assert agent.revoked_at is None


def test_already_decided_proposal_cannot_be_decided_again(db_session):
    incident, agent, _foreign, proposer, approver = setup_records(db_session)
    proposal = create_proposal(
        db_session, proposer, incident.id, proposal_request(agent.id)
    )
    decide_proposal(
        db_session,
        approver,
        proposal.id,
        ProposalDecision(decision="reject", note="Insufficient evidence."),
    )

    with pytest.raises(ProposalConflict):
        decide_proposal(
            db_session,
            approver,
            proposal.id,
            ProposalDecision(decision="approve"),
        )

    assert proposal.status == "rejected"
    assert agent.revoked_at is None



def test_sql_approved_proposal_verifier_checks_exact_request_and_live_approver(db_session):
    incident, agent, _foreign, proposer, approver = setup_records(db_session)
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
        db_session, proposer, incident.id, proposal_request(agent.id)
    )
    decide_proposal(
        db_session,
        approver,
        proposal.id,
        ProposalDecision(decision="approve", note="Verified approval."),
    )

    verifier = SqlApprovedProposalVerifier(
        db_session, current_policy_version=proposal.policy_version
    )
    claims = {
        "tenant_id": proposer.organization_id,
        "proposal_id": proposal.id,
        "request_id": proposal.request_id,
        "action": proposal.action,
        "target_ref": agent.id,
        "policy_version": proposal.policy_version,
        "issued_at": proposal.decided_at + timedelta(seconds=1),
        "expires_at": proposal.expires_at,
    }
    assert verifier.verify_approved_proposal(**claims) is True

    assert verifier.verify_approved_proposal(
        **{**claims, "request_id": uuid4()}
    ) is False
    assert verifier.verify_approved_proposal(
        **{**claims, "tenant_id": uuid4()}
    ) is False
    assert verifier.verify_approved_proposal(
        **{**claims, "target_ref": uuid4()}
    ) is False
    assert verifier.verify_approved_proposal(
        **{**claims, "policy_version": "stale-policy"}
    ) is False

    assert verifier.verify_approved_proposal(
        **{**claims, "issued_at": proposal.decided_at - timedelta(seconds=1)}
    ) is False
    assert verifier.verify_approved_proposal(
        **{**claims, "expires_at": proposal.expires_at + timedelta(seconds=1)}
    ) is False

    membership = (
        db_session.query(OrganizationMembership)
        .filter_by(
            organization_id=approver.organization_id,
            operator_id=approver.operator_id,
        )
        .one()
    )
    membership.is_active = False
    db_session.commit()
    assert verifier.verify_approved_proposal(**claims) is False
