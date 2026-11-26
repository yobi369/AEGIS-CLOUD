"""Authenticated tenant-scoped API for broker public-key registration and revocation."""

import base64
import binascii
from datetime import datetime
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Path, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from aegis_cloud.authorization import AuthorizationDenied, Permission
from aegis_cloud.db import get_db
from aegis_cloud.security import AuthenticatedOperator, require_operator_permission
from aegis_cloud.sql_broker_authorization import (
    BrokerAuthorizationKeyError,
    SqlBrokerAuthorizationKeyStore,
)


class BrokerAuthorizationKeyCreate(BaseModel):
    """Public-only Ed25519 key registration request."""

    model_config = ConfigDict(extra="forbid")

    key_id: str = Field(min_length=1, max_length=120, pattern=r"^[A-Za-z0-9._:-]+$")
    audience: str = Field(
        min_length=1, max_length=120, pattern=r"^[A-Za-z0-9._:-]+$"
    )
    public_key_base64url: str = Field(
        min_length=43, max_length=43, pattern=r"^[A-Za-z0-9_-]{43}$"
    )
    valid_from: datetime
    valid_until: datetime

    @field_validator("valid_from", "valid_until")
    @classmethod
    def require_aware_time(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("key validity timestamps must be timezone-aware")
        return value


class BrokerAuthorizationKeyRead(BaseModel):
    key_id: str
    audience: str
    valid_from: datetime
    valid_until: datetime
    created_at: datetime
    created_by: UUID


class BrokerAuthorizationKeyRevocation(BaseModel):
    key_id: str
    revoked: bool


router = APIRouter(prefix="/v1/broker/authorization-keys", tags=["broker authorization keys"])


def _decode_public_key(encoded: str) -> bytes:
    try:
        decoded = base64.b64decode(encoded + "=", altchars=b"-_", validate=True)
    except (ValueError, binascii.Error) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Ed25519 public key must be valid base64url.",
        ) from exc
    if len(decoded) != 32:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Ed25519 public key must decode to exactly 32 bytes.",
        )
    return decoded


@router.post(
    "",
    response_model=BrokerAuthorizationKeyRead,
    status_code=status.HTTP_201_CREATED,
)
def register_broker_authorization_key(
    request: BrokerAuthorizationKeyCreate,
    session: Session = Depends(get_db),  # noqa: B008
    operator: AuthenticatedOperator = Depends(  # noqa: B008
        require_operator_permission(Permission.OPERATOR_MANAGE)  # noqa: B008
    ),
) -> BrokerAuthorizationKeyRead:
    """Register a public key; private signing material is never accepted."""
    try:
        row = SqlBrokerAuthorizationKeyStore(session).register(
            tenant_id=operator.organization_id,
            key_id=request.key_id,
            audience=request.audience,
            public_key=_decode_public_key(request.public_key_base64url),
            valid_from=request.valid_from,
            valid_until=request.valid_until,
            actor=operator,
        )
        session.commit()
    except AuthorizationDenied as exc:
        session.rollback()
        raise HTTPException(
            status_code=403, detail="Current operator permission is required."
        ) from exc
    except BrokerAuthorizationKeyError as exc:
        session.rollback()
        status_code = (
            403 if "inactive" in str(exc) or "stale" in str(exc) else 422
        )
        raise HTTPException(status_code=status_code, detail=str(exc)) from exc
    except IntegrityError as exc:
        session.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Broker authorization key ID already exists.",
        ) from exc

    return BrokerAuthorizationKeyRead(
        key_id=row.key_id,
        audience=row.audience,
        valid_from=row.valid_from,
        valid_until=row.valid_until,
        created_at=row.created_at,
        created_by=row.created_by,
    )


@router.delete(
    "/{key_id}",
    response_model=BrokerAuthorizationKeyRevocation,
)
def revoke_broker_authorization_key(
    key_id: str = Path(
        min_length=1, max_length=120, pattern=r"^[A-Za-z0-9._:-]+$"
    ),
    session: Session = Depends(get_db),  # noqa: B008
    operator: AuthenticatedOperator = Depends(  # noqa: B008
        require_operator_permission(Permission.OPERATOR_MANAGE)  # noqa: B008
    ),
) -> BrokerAuthorizationKeyRevocation:
    """Revoke a tenant-scoped key once; revocation cannot be undone."""
    try:
        revoked = SqlBrokerAuthorizationKeyStore(session).revoke(
            tenant_id=operator.organization_id,
            key_id=key_id,
            actor=operator,
        )
        session.commit()
    except AuthorizationDenied as exc:
        session.rollback()
        raise HTTPException(
            status_code=403, detail="Current operator permission is required."
        ) from exc
    except BrokerAuthorizationKeyError as exc:
        session.rollback()
        if "not found" in str(exc):
            status_code = status.HTTP_404_NOT_FOUND
        elif "inactive" in str(exc) or "stale" in str(exc):
            status_code = status.HTTP_403_FORBIDDEN
        else:
            status_code = status.HTTP_422_UNPROCESSABLE_ENTITY
        raise HTTPException(status_code=status_code, detail=str(exc)) from exc
    return BrokerAuthorizationKeyRevocation(key_id=key_id, revoked=revoked)
