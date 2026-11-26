"""Fail-closed admission orchestration for the non-privileged broker boundary."""

from datetime import datetime
from typing import Protocol
from uuid import UUID

from sqlalchemy.orm import Session

from aegis_cloud.broker_job_state import BrokerJobReservation
from aegis_cloud.host_broker_protocol import (
    AuthorizationVerifier,
    BrokerJobRequest,
    BrokerProtocolError,
    ReplayStore,
    validate_broker_request,
)
from aegis_cloud.sql_broker_job_store import SqlBrokerJobStore


class BrokerAdmissionError(ValueError):
    """Raised when a request lacks a valid, approved human authorization."""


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
