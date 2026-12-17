"""PostgreSQL-backed atomic replay protection for broker authorization requests."""

from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import delete, select, tuple_
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from aegis_cloud.broker_authorization_nonce_model import BrokerAuthorizationNonce


class BrokerReplayStoreError(RuntimeError):
    """Raised when durable replay protection cannot safely be provided."""


class SqlBrokerReplayStore:
    """Consume authorization nonces using a PostgreSQL uniqueness constraint.

    The caller owns the transaction and must commit the nonce before any
    external side effect. A conflict is a replay. Cleanup is bounded to rows
    expired for at least 24 hours so the configured clock-skew window has elapsed.
    """

    def __init__(self, session: Session) -> None:
        self._session = session

    def consume(
        self, *, scope_id: str, key_id: str, nonce: UUID, expires_at: datetime
    ) -> bool:
        if self._session.get_bind().dialect.name != "postgresql":
            raise BrokerReplayStoreError(
                "durable broker replay protection requires PostgreSQL"
            )
        if not scope_id or len(scope_id) > 160:
            raise BrokerReplayStoreError("replay scope ID is invalid")
        if not key_id or len(key_id) > 120:
            raise BrokerReplayStoreError("broker signing key ID is invalid")
        if expires_at.tzinfo is None or expires_at.utcoffset() is None:
            raise BrokerReplayStoreError("nonce expiry must be timezone-aware")
        if expires_at <= datetime.now(UTC):
            raise BrokerReplayStoreError("nonce expiry must be in the future")

        if scope_id != "legacy-global":
            legacy_replay = self._session.scalar(
                select(BrokerAuthorizationNonce.nonce).where(
                    BrokerAuthorizationNonce.scope_id == "legacy-global",
                    BrokerAuthorizationNonce.key_id == key_id,
                    BrokerAuthorizationNonce.nonce == nonce,
                    BrokerAuthorizationNonce.expires_at > datetime.now(UTC),
                )
            )
            if legacy_replay is not None:
                return False

        statement = (
            insert(BrokerAuthorizationNonce)
            .values(
                scope_id=scope_id,
                key_id=key_id,
                nonce=nonce,
                expires_at=expires_at,
                created_at=datetime.now(UTC),
            )
            .on_conflict_do_nothing(
                index_elements=[
                    BrokerAuthorizationNonce.scope_id,
                    BrokerAuthorizationNonce.key_id,
                    BrokerAuthorizationNonce.nonce,
                ]
            )
            .returning(BrokerAuthorizationNonce.nonce)
        )
        inserted = self._session.execute(statement).scalar_one_or_none()
        return inserted is not None

    def purge_expired(
        self,
        *,
        now: datetime | None = None,
        batch_size: int = 1000,
    ) -> int:
        """Delete at most batch_size nonces expired for 24 hours or longer.

        The caller owns the transaction. SKIP LOCKED permits multiple cleanup
        workers without selecting the same rows. The 24-hour grace is
        intentionally much longer than the authorization clock-skew allowance.
        """
        if self._session.get_bind().dialect.name != "postgresql":
            raise BrokerReplayStoreError(
                "durable broker replay cleanup requires PostgreSQL"
            )
        if type(batch_size) is not int or not 1 <= batch_size <= 10_000:
            raise BrokerReplayStoreError("nonce cleanup batch size is invalid")
        current = now or datetime.now(UTC)
        if current.tzinfo is None or current.utcoffset() is None:
            raise BrokerReplayStoreError("nonce cleanup time must be timezone-aware")

        cutoff = current.astimezone(UTC) - timedelta(hours=24)
        expired_batch = (
            select(
                BrokerAuthorizationNonce.scope_id,
                BrokerAuthorizationNonce.key_id,
                BrokerAuthorizationNonce.nonce,
            )
            .where(BrokerAuthorizationNonce.expires_at < cutoff)
            .order_by(BrokerAuthorizationNonce.expires_at)
            .limit(batch_size)
            .with_for_update(skip_locked=True)
            .cte("expired_broker_nonce_batch")
        )
        statement = (
            delete(BrokerAuthorizationNonce)
            .where(
                tuple_(
                    BrokerAuthorizationNonce.scope_id,
                    BrokerAuthorizationNonce.key_id,
                    BrokerAuthorizationNonce.nonce,
                ).in_(
                    select(
                        expired_batch.c.scope_id,
                        expired_batch.c.key_id,
                        expired_batch.c.nonce,
                    )
                )
            )
            .returning(BrokerAuthorizationNonce.nonce)
        )
        return len(self._session.execute(statement).scalars().all())
