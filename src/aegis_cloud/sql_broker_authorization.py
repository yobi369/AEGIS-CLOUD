"""Database-backed broker public-key registry and Ed25519 request verifier."""

import base64
import binascii
from datetime import UTC, datetime, timedelta
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis_cloud.authorization import Permission, require_permission
from aegis_cloud.broker_authorization_key_model import BrokerAuthorizationKey
from aegis_cloud.models import AuditRecord, Operator, Organization, OrganizationMembership
from aegis_cloud.security import AuthenticatedOperator


class BrokerAuthorizationKeyError(ValueError):
    """Raised when a broker public-key lifecycle operation is invalid."""


class SqlBrokerAuthorizationKeyStore:
    """Register immutable public keys and support one-way, audited revocation."""

    def __init__(
        self,
        session: Session,
        *,
        maximum_lifetime: timedelta = timedelta(days=90),
    ) -> None:
        if maximum_lifetime <= timedelta(0):
            raise ValueError("maximum key lifetime must be positive")
        self._session = session
        self._maximum_lifetime = maximum_lifetime

    def _authorize_actor(self, actor: AuthenticatedOperator, tenant_id: UUID) -> None:
        if actor.organization_id != tenant_id:
            raise BrokerAuthorizationKeyError("key administration is tenant-scoped")
        require_permission(actor.role, Permission.OPERATOR_MANAGE)
        organization = self._session.scalar(
            select(Organization.id).where(
                Organization.id == tenant_id,
                Organization.is_active.is_(True),
            )
        )
        operator = self._session.scalar(
            select(Operator.id).where(
                Operator.id == actor.operator_id,
                Operator.is_active.is_(True),
                Operator.revoked_at.is_(None),
            )
        )
        membership = self._session.scalar(
            select(OrganizationMembership).where(
                OrganizationMembership.organization_id == tenant_id,
                OrganizationMembership.operator_id == actor.operator_id,
                OrganizationMembership.is_active.is_(True),
            )
        )
        if organization is None or operator is None or membership is None:
            raise BrokerAuthorizationKeyError(
                "key administrator identity or membership is inactive"
            )
        if membership.role != actor.role:
            raise BrokerAuthorizationKeyError("key administrator role is stale")
        require_permission(membership.role, Permission.OPERATOR_MANAGE)

    def register(
        self,
        *,
        tenant_id: UUID,
        key_id: str,
        audience: str,
        public_key: bytes,
        valid_from: datetime,
        valid_until: datetime,
        actor: AuthenticatedOperator,
    ) -> BrokerAuthorizationKey:
        self._authorize_actor(actor, tenant_id)
        if not key_id or len(key_id) > 120 or not audience or len(audience) > 120:
            raise BrokerAuthorizationKeyError("key ID or audience is invalid")
        if len(public_key) != 32:
            raise BrokerAuthorizationKeyError("Ed25519 public key must contain 32 bytes")
        try:
            Ed25519PublicKey.from_public_bytes(public_key)
        except ValueError as exc:
            raise BrokerAuthorizationKeyError("Ed25519 public key is malformed") from exc
        if (
            valid_from.tzinfo is None
            or valid_from.utcoffset() is None
            or valid_until.tzinfo is None
            or valid_until.utcoffset() is None
        ):
            raise BrokerAuthorizationKeyError("key validity timestamps must be timezone-aware")
        if valid_until <= valid_from:
            raise BrokerAuthorizationKeyError("key validity interval is invalid")
        if valid_until - valid_from > self._maximum_lifetime:
            raise BrokerAuthorizationKeyError("key validity exceeds maximum lifetime")
        created_at = datetime.now(UTC)
        if valid_from.astimezone(UTC) < created_at - timedelta(seconds=30):
            raise BrokerAuthorizationKeyError("key validity cannot be backdated")

        row = BrokerAuthorizationKey(
            tenant_id=tenant_id,
            key_id=key_id,
            audience=audience,
            public_key=public_key,
            valid_from=valid_from.astimezone(UTC),
            valid_until=valid_until.astimezone(UTC),
            created_by=actor.operator_id,
            created_at=created_at,
        )
        self._session.add(row)
        self._session.flush()
        self._session.add(
            AuditRecord(
                organization_id=tenant_id,
                actor_type="operator",
                actor_id=actor.operator_id,
                action="broker.authorization_key.registered",
                target_id=row.id,
                details={
                    "key_id": key_id,
                    "audience": audience,
                    "valid_from": row.valid_from.isoformat(),
                    "valid_until": row.valid_until.isoformat(),
                },
            )
        )
        self._session.flush()
        return row

    def rotate(
        self,
        *,
        tenant_id: UUID,
        old_key_id: str,
        key_id: str,
        audience: str,
        public_key: bytes,
        valid_from: datetime,
        valid_until: datetime,
        actor: AuthenticatedOperator,
    ) -> BrokerAuthorizationKey:
        """Register a replacement and revoke its predecessor atomically."""
        self._authorize_actor(actor, tenant_id)
        with self._session.begin_nested():
            replacement = self.register(
                tenant_id=tenant_id,
                key_id=key_id,
                audience=audience,
                public_key=public_key,
                valid_from=valid_from,
                valid_until=valid_until,
                actor=actor,
            )
            predecessor = self._session.scalar(
                select(BrokerAuthorizationKey)
                .where(
                    BrokerAuthorizationKey.tenant_id == tenant_id,
                    BrokerAuthorizationKey.key_id == old_key_id,
                )
                .with_for_update()
            )
            if predecessor is None:
                raise BrokerAuthorizationKeyError(
                    "previous broker authorization key was not found"
                )
            if predecessor.revoked_at is not None:
                raise BrokerAuthorizationKeyError(
                    "previous broker authorization key is already revoked"
                )
            if predecessor.audience != audience:
                raise BrokerAuthorizationKeyError(
                    "replacement key audience must match previous key"
                )
            if not self.revoke(
                tenant_id=tenant_id,
                key_id=old_key_id,
                actor=actor,
            ):
                raise BrokerAuthorizationKeyError(
                    "previous broker authorization key could not be revoked"
                )
            return replacement

    def revoke(
        self,
        *,
        tenant_id: UUID,
        key_id: str,
        actor: AuthenticatedOperator,
    ) -> bool:
        self._authorize_actor(actor, tenant_id)
        row = self._session.scalar(
            select(BrokerAuthorizationKey)
            .where(
                BrokerAuthorizationKey.tenant_id == tenant_id,
                BrokerAuthorizationKey.key_id == key_id,
            )
            .with_for_update()
        )
        if row is None:
            raise BrokerAuthorizationKeyError("broker authorization key was not found")
        if row.revoked_at is not None:
            return False

        row.revoked_at = datetime.now(UTC)
        self._session.add(
            AuditRecord(
                organization_id=tenant_id,
                actor_type="operator",
                actor_id=actor.operator_id,
                action="broker.authorization_key.revoked",
                target_id=row.id,
                details={"key_id": key_id, "audience": row.audience},
            )
        )
        self._session.flush()
        return True


class SqlEd25519AuthorizationVerifier:
    """Verify signatures only under active tenant/audience-scoped DB registrations."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def verify(
        self,
        key_id: str,
        message: bytes,
        signature: str,
        *,
        tenant_id: UUID,
        audience: str,
        issued_at: datetime,
        expires_at: datetime,
    ) -> bool:
        row = self._session.scalar(
            select(BrokerAuthorizationKey).where(
                BrokerAuthorizationKey.tenant_id == tenant_id,
                BrokerAuthorizationKey.key_id == key_id,
                BrokerAuthorizationKey.audience == audience,
                BrokerAuthorizationKey.revoked_at.is_(None),
                BrokerAuthorizationKey.valid_from <= issued_at,
                BrokerAuthorizationKey.valid_until >= expires_at,
            )
        )
        if row is None or len(row.public_key) != 32:
            return False
        try:
            public_key = Ed25519PublicKey.from_public_bytes(row.public_key)
            signature_bytes = base64.urlsafe_b64decode(
                signature + "=" * (-len(signature) % 4)
            )
            public_key.verify(signature_bytes, message)
        except (InvalidSignature, ValueError, binascii.Error):
            return False
        return True
