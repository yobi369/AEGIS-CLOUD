"""PostgreSQL recovery-lease coordination; no worker or host operations."""
from datetime import datetime, timedelta
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from aegis_cloud.broker_job_persistence_model import BrokerJob
from aegis_cloud.broker_job_state import BrokerJobState
from aegis_cloud.broker_recovery_lease_model import BrokerRecoveryLease


class BrokerRecoveryLeaseError(ValueError):
    """Raised when lease ownership or recovery eligibility is invalid."""


class BrokerRecoveryLeaseRecord(BaseModel):
    """Immutable recovery ownership receipt with a monotonic fencing token."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tenant_id: UUID
    job_id: UUID
    owner_id: UUID
    fencing_token: int = Field(gt=0)
    acquired_at: datetime
    expires_at: datetime


class SqlBrokerRecoveryLeaseStore:
    """PostgreSQL-only lease store; callers own and commit the transaction."""

    def __init__(self, session: Session) -> None:
        self._session = session

    @staticmethod
    def _record(row: BrokerRecoveryLease) -> BrokerRecoveryLeaseRecord:
        return BrokerRecoveryLeaseRecord(
            tenant_id=row.tenant_id,
            job_id=row.job_id,
            owner_id=row.owner_id,
            fencing_token=row.fencing_token,
            acquired_at=row.acquired_at,
            expires_at=row.expires_at,
        )

    @staticmethod
    def _validate_fencing_token(fencing_token: int) -> None:
        if (
            isinstance(fencing_token, bool)
            or not isinstance(fencing_token, int)
            or fencing_token <= 0
        ):
            raise BrokerRecoveryLeaseError("fencing token must be a positive integer")

    def acquire(
        self,
        *,
        tenant_id: UUID,
        job_id: UUID,
        owner_id: UUID,
        lease_seconds: int = 30,
    ) -> BrokerRecoveryLeaseRecord | None:
        """Acquire an expired/unowned lease; return None while another owner holds it.

        Only indeterminate jobs may be leased. The PostgreSQL upsert increments
        the fencing token on every successful takeover. Database time determines
        lease expiry, avoiding worker-clock skew. The caller must commit before
        treating the lease as owned.
        """
        if self._session.bind is None or self._session.bind.dialect.name != "postgresql":
            raise BrokerRecoveryLeaseError("recovery leases require PostgreSQL")
        if isinstance(lease_seconds, bool) or not 1 <= lease_seconds <= 300:
            raise BrokerRecoveryLeaseError("lease duration must be between 1 and 300 seconds")

        job = self._session.scalar(
            select(BrokerJob)
            .where(BrokerJob.tenant_id == tenant_id, BrokerJob.id == job_id)
            .with_for_update()
        )
        if job is None:
            raise BrokerRecoveryLeaseError("broker job was not found for this tenant")
        if job.state != BrokerJobState.INDETERMINATE.value:
            raise BrokerRecoveryLeaseError("recovery lease requires an indeterminate job")

        table = BrokerRecoveryLease.__table__
        statement = insert(BrokerRecoveryLease).values(
            id=uuid4(),
            tenant_id=tenant_id,
            job_id=job_id,
            owner_id=owner_id,
            fencing_token=1,
            acquired_at=func.now(),
            expires_at=func.now() + timedelta(seconds=lease_seconds),
        )
        statement = statement.on_conflict_do_update(
            index_elements=[table.c.tenant_id, table.c.job_id],
            set_={
                "owner_id": owner_id,
                "fencing_token": table.c.fencing_token + 1,
                "acquired_at": func.now(),
                "expires_at": func.now() + timedelta(seconds=lease_seconds),
            },
            where=table.c.expires_at <= func.now(),
        ).returning(BrokerRecoveryLease)
        row = self._session.execute(statement).scalar_one_or_none()
        return self._record(row) if row is not None else None

    def renew(
        self,
        *,
        tenant_id: UUID,
        job_id: UUID,
        owner_id: UUID,
        fencing_token: int,
        lease_seconds: int = 30,
    ) -> BrokerRecoveryLeaseRecord | None:
        """Renew only a currently active lease held under the exact fence."""
        self._validate_fencing_token(fencing_token)
        if self._session.bind is None or self._session.bind.dialect.name != "postgresql":
            raise BrokerRecoveryLeaseError("recovery leases require PostgreSQL")
        if isinstance(lease_seconds, bool) or not 1 <= lease_seconds <= 300:
            raise BrokerRecoveryLeaseError("lease duration must be between 1 and 300 seconds")
        job = self._session.scalar(
            select(BrokerJob)
            .where(BrokerJob.tenant_id == tenant_id, BrokerJob.id == job_id)
            .with_for_update()
        )
        if job is None:
            raise BrokerRecoveryLeaseError("broker job was not found for this tenant")
        if job.state != BrokerJobState.INDETERMINATE.value:
            return None

        result = self._session.execute(
            update(BrokerRecoveryLease)
            .where(
                BrokerRecoveryLease.tenant_id == tenant_id,
                BrokerRecoveryLease.job_id == job_id,
                BrokerRecoveryLease.owner_id == owner_id,
                BrokerRecoveryLease.fencing_token == fencing_token,
                BrokerRecoveryLease.expires_at > func.now(),
            )
            .values(expires_at=func.now() + timedelta(seconds=lease_seconds))
            .returning(BrokerRecoveryLease)
        ).scalar_one_or_none()
        return self._record(result) if result is not None else None

    def release(
        self,
        *,
        tenant_id: UUID,
        job_id: UUID,
        owner_id: UUID,
        fencing_token: int,
    ) -> bool:
        """Expire only the exact owner/fence; stale workers cannot release a successor."""
        self._validate_fencing_token(fencing_token)
        if self._session.bind is None or self._session.bind.dialect.name != "postgresql":
            raise BrokerRecoveryLeaseError("recovery leases require PostgreSQL")
        result = self._session.execute(
            update(BrokerRecoveryLease)
            .where(
                BrokerRecoveryLease.tenant_id == tenant_id,
                BrokerRecoveryLease.job_id == job_id,
                BrokerRecoveryLease.owner_id == owner_id,
                BrokerRecoveryLease.fencing_token == fencing_token,
            )
            .values(expires_at=func.now())
        )
        return result.rowcount == 1
