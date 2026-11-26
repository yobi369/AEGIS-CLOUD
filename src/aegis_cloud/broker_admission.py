"""Fail-closed admission orchestration for the non-privileged broker boundary."""

from datetime import UTC, datetime
from typing import Protocol
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis_cloud.authorization import Permission, has_permission
from aegis_cloud.broker_job_state import BrokerJobReservation
from aegis_cloud.host_broker_protocol import (
    AuthorizationVerifier,
    BrokerJobRequest,
    BrokerProtocolError,
    ReplayStore,
    validate_broker_request,
)
from aegis_cloud.models import Agent, Incident, Operator, Organization, OrganizationMembership
from aegis_cloud.response_proposals import ResponseProposal
from aegis_cloud.sql_broker_job_store import SqlBrokerJobStore


class BrokerAdmissionError(ValueError):
    """Raised when a request lacks a valid, approved human authorization."""


class SqlApprovedProposalVerifier:
    """Verify exact approved proposal bindings against current tenant DB state."""

    def __init__(self, session: Session, *, current_policy_version: str) -> None:
        if not current_policy_version or len(current_policy_version) > 80:
            raise ValueError("current policy version is invalid")
        self._session = session
        self._current_policy_version = current_policy_version

    def verify_approved_proposal(
        self,
        *,
        tenant_id: UUID,
        proposal_id: UUID,
        request_id: UUID,
        action: str,
        target_ref: UUID,
        policy_version: str,
        issued_at: datetime,
        expires_at: datetime,
    ) -> bool:
        proposal = self._session.scalar(
            select(ResponseProposal).where(
                ResponseProposal.organization_id == tenant_id,
                ResponseProposal.id == proposal_id,
                ResponseProposal.request_id == request_id,
                ResponseProposal.action == action,
                ResponseProposal.agent_id == target_ref,
                ResponseProposal.policy_version == policy_version,
                ResponseProposal.policy_version == self._current_policy_version,
                ResponseProposal.status == "approved",
            )
        )
        if proposal is None or proposal.decided_by is None:
            return False
        if proposal.decided_by == proposal.requested_by:
            return False

        expiry = proposal.expires_at
        if expiry.tzinfo is None or expiry.utcoffset() is None:
            expiry = expiry.replace(tzinfo=UTC)
        if expiry <= datetime.now(UTC):
            return False
        if proposal.decided_at is None:
            return False
        approved_at = proposal.decided_at
        if approved_at.tzinfo is None or approved_at.utcoffset() is None:
            approved_at = approved_at.replace(tzinfo=UTC)
        if issued_at < approved_at or expires_at > expiry:
            return False

        organization = self._session.scalar(
            select(Organization).where(
                Organization.id == tenant_id,
                Organization.is_active.is_(True),
            )
        )
        if organization is None:
            return False

        incident = self._session.scalar(
            select(Incident.id).where(
                Incident.id == proposal.incident_id,
                Incident.organization_id == tenant_id,
                Incident.status != "resolved",
            )
        )
        if incident is None:
            return False

        agent = self._session.scalar(
            select(Agent.id).where(
                Agent.id == target_ref,
                Agent.organization_id == tenant_id,
                Agent.revoked_at.is_(None),
            )
        )
        if agent is None:
            return False

        requester = self._session.scalar(
            select(Operator.id).where(
                Operator.id == proposal.requested_by,
                Operator.is_active.is_(True),
                Operator.revoked_at.is_(None),
            )
        )
        approver = self._session.scalar(
            select(Operator.id).where(
                Operator.id == proposal.decided_by,
                Operator.is_active.is_(True),
                Operator.revoked_at.is_(None),
            )
        )
        if requester is None or approver is None:
            return False

        membership = self._session.scalar(
            select(OrganizationMembership).where(
                OrganizationMembership.organization_id == tenant_id,
                OrganizationMembership.operator_id == proposal.decided_by,
                OrganizationMembership.is_active.is_(True),
            )
        )
        return membership is not None and has_permission(
            membership.role, Permission.REMEDIATION_APPROVE
        )


class ApprovedProposalVerifier(Protocol):
    """Trusted adapter for current, tenant-scoped human approval state."""

    def verify_approved_proposal(
        self,
        *,
        tenant_id: UUID,
        proposal_id: UUID,
        request_id: UUID,
        action: str,
        target_ref: UUID,
        policy_version: str,
        issued_at: datetime,
        expires_at: datetime,
    ) -> bool:
        """Confirm exact proposal binding, active approval, and separation of duties."""


def admit_broker_request(
    request: BrokerJobRequest,
    *,
    session: Session,
    signature_verifier: AuthorizationVerifier,
    replay_store: ReplayStore,
    proposal_verifier: ApprovedProposalVerifier,
    expected_audience: str,
    now: datetime | None = None,
) -> BrokerJobReservation:
    """Verify human approval, signature and nonce, then reserve in one savepoint.

    The caller owns the outer transaction and must commit it before any
    external side effect. The savepoint ensures a failed reservation does not
    leave a consumed nonce behind. This function never dispatches or executes.
    """
    envelope = request.envelope
    with session.begin_nested():
        approved = proposal_verifier.verify_approved_proposal(
            tenant_id=envelope.tenant_id,
            proposal_id=envelope.proposal_id,
            request_id=envelope.request_id,
            action=envelope.action,
            target_ref=envelope.target_ref,
            policy_version=envelope.policy_version,
            issued_at=envelope.issued_at,
            expires_at=envelope.expires_at,
        )
        if not approved:
            raise BrokerAdmissionError("no matching active human approval exists")

        fingerprint = validate_broker_request(
            request,
            verifier=signature_verifier,
            replay_store=replay_store,
            expected_audience=expected_audience,
            now=now,
        )
        reservation = SqlBrokerJobStore(session).reserve(request)
        if reservation.request_fingerprint != fingerprint:
            raise BrokerProtocolError("reserved request fingerprint does not match admission")
        return reservation
