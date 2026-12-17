"""Authenticated tenant-scoped API for broker public-key registration and revocation."""

import base64
import binascii
import hashlib
import json
from datetime import UTC, datetime
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import APIRouter, Depends, HTTPException, Path, Query, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from aegis_cloud.authorization import AuthorizationDenied, Permission
from aegis_cloud.broker_authorization_key_model import BrokerAuthorizationKey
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
    proof_signature_base64url: str = Field(
        min_length=86, max_length=86, pattern=r"^[A-Za-z0-9_-]{86}$"
    )
    valid_from: datetime
    valid_until: datetime

    @field_validator("valid_from", "valid_until")
    @classmethod
    def require_aware_time(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("key validity timestamps must be timezone-aware")
        return value


class BrokerAuthorizationKeyRotationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    old_key_id: str = Field(
        min_length=1, max_length=120, pattern=r"^[A-Za-z0-9._:-]+$"
    )
    replacement: BrokerAuthorizationKeyCreate


class BrokerAuthorizationKeyRead(BaseModel):
    key_id: str
    audience: str
    valid_from: datetime
    valid_until: datetime
    created_at: datetime
    created_by: UUID
    revoked_at: datetime | None = None


class BrokerAuthorizationKeyPage(BaseModel):
    items: list[BrokerAuthorizationKeyRead]
    total: int
    limit: int
    offset: int


class BrokerAuthorizationKeyRevocation(BaseModel):
    key_id: str
    revoked: bool


router = APIRouter(prefix="/v1/broker/authorization-keys", tags=["broker authorization keys"])


def canonical_key_registration_proof_payload(
    *,
    tenant_id: UUID,
    key_id: str,
    audience: str,
    public_key: bytes,
    valid_from: datetime,
    valid_until: datetime,
) -> bytes:
    """Bind key proof-of-possession to the exact tenant registration claims."""
    payload = {
        "format_version": "v1",
        "tenant_id": str(tenant_id),
        "key_id": key_id,
        "audience": audience,
        "public_key_sha256": hashlib.sha256(public_key).hexdigest(),
        "valid_from": valid_from.astimezone(UTC).isoformat(),
        "valid_until": valid_until.astimezone(UTC).isoformat(),
    }
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def _verify_key_registration_proof(
    *,
    tenant_id: UUID,
    request: BrokerAuthorizationKeyCreate,
    public_key: bytes,
) -> None:
    try:
        signature = base64.b64decode(
            request.proof_signature_base64url
            + "=" * (-len(request.proof_signature_base64url) % 4),
            altchars=b"-_",
            validate=True,
        )
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            signature,
            canonical_key_registration_proof_payload(
                tenant_id=tenant_id,
                key_id=request.key_id,
                audience=request.audience,
                public_key=public_key,
                valid_from=request.valid_from,
                valid_until=request.valid_until,
            ),
        )
    except (InvalidSignature, ValueError, binascii.Error) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Ed25519 key registration proof is invalid.",
        ) from exc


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


@router.get("", response_model=BrokerAuthorizationKeyPage)
def list_broker_authorization_keys(
    include_revoked: bool = Query(default=False),  # noqa: B008
    limit: int = Query(default=50, ge=1, le=100),  # noqa: B008
    offset: int = Query(default=0, ge=0),  # noqa: B008
    session: Session = Depends(get_db),  # noqa: B008
    operator: AuthenticatedOperator = Depends(  # noqa: B008
        require_operator_permission(Permission.OPERATOR_MANAGE)  # noqa: B008
    ),
) -> BrokerAuthorizationKeyPage:
    """List only public key metadata for the authenticated tenant."""
    filters = [BrokerAuthorizationKey.tenant_id == operator.organization_id]
    if not include_revoked:
        filters.append(BrokerAuthorizationKey.revoked_at.is_(None))
    total = session.scalar(
        select(func.count()).select_from(BrokerAuthorizationKey).where(*filters)
    ) or 0
    rows = session.scalars(
        select(BrokerAuthorizationKey)
        .where(*filters)
        .order_by(
            BrokerAuthorizationKey.created_at.desc(),
            BrokerAuthorizationKey.key_id,
        )
        .limit(limit)
        .offset(offset)
    ).all()
    return BrokerAuthorizationKeyPage(
        items=[
            BrokerAuthorizationKeyRead(
                key_id=row.key_id,
                audience=row.audience,
                valid_from=row.valid_from,
                valid_until=row.valid_until,
                created_at=row.created_at,
                created_by=row.created_by,
                revoked_at=row.revoked_at,
            )
            for row in rows
        ],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.post(
    "/rotate",
    response_model=BrokerAuthorizationKeyRead,
    status_code=status.HTTP_201_CREATED,
)
def rotate_broker_authorization_key(
    request: BrokerAuthorizationKeyRotationRequest,
    session: Session = Depends(get_db),  # noqa: B008
    operator: AuthenticatedOperator = Depends(  # noqa: B008
        require_operator_permission(Permission.OPERATOR_MANAGE)  # noqa: B008
    ),
) -> BrokerAuthorizationKeyRead:
    """Atomically register a replacement key and revoke its predecessor."""
    replacement = request.replacement
    try:
        public_key = _decode_public_key(replacement.public_key_base64url)
        _verify_key_registration_proof(
            tenant_id=operator.organization_id,
            request=replacement,
            public_key=public_key,
        )
        row = SqlBrokerAuthorizationKeyStore(session).rotate(
            tenant_id=operator.organization_id,
            old_key_id=request.old_key_id,
            key_id=replacement.key_id,
            audience=replacement.audience,
            public_key=public_key,
            valid_from=replacement.valid_from,
            valid_until=replacement.valid_until,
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
        elif "already revoked" in str(exc):
            status_code = status.HTTP_409_CONFLICT
        elif "inactive" in str(exc) or "stale" in str(exc):
            status_code = status.HTTP_403_FORBIDDEN
        else:
            status_code = status.HTTP_422_UNPROCESSABLE_ENTITY
        raise HTTPException(status_code=status_code, detail=str(exc)) from exc
    except IntegrityError as exc:
        session.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Replacement broker authorization key ID already exists.",
        ) from exc

    return BrokerAuthorizationKeyRead(
        key_id=row.key_id,
        audience=row.audience,
        valid_from=row.valid_from,
        valid_until=row.valid_until,
        created_at=row.created_at,
        created_by=row.created_by,
        revoked_at=row.revoked_at,
    )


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
        public_key = _decode_public_key(request.public_key_base64url)
        _verify_key_registration_proof(
            tenant_id=operator.organization_id,
            request=request,
            public_key=public_key,
        )
        row = SqlBrokerAuthorizationKeyStore(session).register(
            tenant_id=operator.organization_id,
            key_id=request.key_id,
            audience=request.audience,
            public_key=public_key,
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
        revoked_at=row.revoked_at,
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
