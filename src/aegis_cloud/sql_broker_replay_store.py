"""PostgreSQL-backed atomic replay protection for broker authorization requests."""

from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from aegis_cloud.broker_authorization_nonce_model import BrokerAuthorizationNonce


class BrokerReplayStoreError(RuntimeError):
    """Raised when durable replay protection cannot safely be provided."""


class SqlBrokerReplayStore:
    """Consume authorization nonces using a PostgreSQL uniqueness constraint.

    The caller owns the transaction and must commit the nonce before any
    external side effect. A conflict is a replay. Expired rows may be pruned
    operationally after their signed request expiry; pruning is not implemented
    here and must not be performed before expiry.
    """

    def __init__(self, session: Session) -> None:
        self._session = session

    def consume(self, *, key_id: str, nonce: UUID, expires_at: datetime) -> bool:
        if self._session.get_bind().dialect.name != "postgresql":
            raise BrokerReplayStoreError(
                "durable broker replay protection requires PostgreSQL"
            )
        if not key_id or len(key_id) > 120:
            raise BrokerReplayStoreError("broker signing key ID is invalid")
        if expires_at.tzinfo is None or expires_at.utcoffset() is None:
            raise BrokerReplayStoreError("nonce expiry must be timezone-aware")
        if expires_at <= datetime.now(UTC):
            raise BrokerReplayStoreError("nonce expiry must be in the future")

        statement = (
            insert(BrokerAuthorizationNonce)
            .values(
                key_id=key_id,
                nonce=nonce,
                expires_at=expires_at,
                created_at=datetime.now(UTC),
            )
            .on_conflict_do_nothing(
                index_elements=[
                    BrokerAuthorizationNonce.key_id,
                    BrokerAuthorizationNonce.nonce,
                ]
            )
            .returning(BrokerAuthorizationNonce.nonce)
        )
        inserted = self._session.execute(statement).scalar_one_or_none()
        return inserted is not None
