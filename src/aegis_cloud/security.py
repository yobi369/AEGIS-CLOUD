"""Credential issuance and authentication helpers for agents and operators."""

import base64
import hashlib
import re
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import utils
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from fastapi import Depends, Header, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from aegis_cloud.authorization import AuthorizationDenied, Permission, require_permission
from aegis_cloud.db import get_db
from aegis_cloud.models import (
    Agent,
    AgentEventNonce,
    Operator,
    Organization,
    OrganizationMembership,
)

bearer_scheme = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class AuthenticatedAgent:
    """Verified workload identity; tenant identity is derived from the database."""

    agent_id: UUID
    organization_id: UUID


@dataclass(frozen=True)
class AuthenticatedOperator:
    """Verified human identity and role within one explicitly selected tenant."""

    operator_id: UUID
    organization_id: UUID
    role: str


def hash_token(token: str) -> str:
    """Hash a high-entropy bearer token before it is persisted."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _b64url_encode(value: bytes) -> str:
    """Encode bytes as unpadded URL-safe Base64."""
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64url_decode(value: str) -> bytes:
    """Decode canonical unpadded URL-safe Base64 and reject malformed input."""
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ValueError("invalid Base64URL value")
    padded = value + "=" * (-len(value) % 4)
    decoded = base64.b64decode(padded, altchars=b"-_", validate=True)
    if _b64url_encode(decoded) != value:
        raise ValueError("non-canonical Base64URL value")
    return decoded


def _verify_ed25519_signature(public_key: str, signature: bytes, message: bytes) -> None:
    """Verify the currently supported Ed25519 signing profile."""
    if len(signature) != 64:
        raise ValueError("invalid Ed25519 signature length")
    raw_public_key = _b64url_decode(public_key)
    if len(raw_public_key) != 32:
        raise ValueError("invalid Ed25519 public key length")
    Ed25519PublicKey.from_public_bytes(raw_public_key).verify(signature, message)


def _verify_ecdsa_p256_signature(public_key: str, signature: bytes, message: bytes) -> None:
    """Verify an ECDSA P-256/SHA-256 signature using canonical DER public-key encoding."""
    if not 8 <= len(signature) <= 80:
        raise ValueError("invalid ECDSA signature length")
    r_value, s_value = utils.decode_dss_signature(signature)
    if utils.encode_dss_signature(r_value, s_value) != signature:
        raise ValueError("non-canonical ECDSA signature")
    loaded = serialization.load_der_public_key(_b64url_decode(public_key))
    if not isinstance(loaded, ec.EllipticCurvePublicKey):
        raise ValueError("registered key is not an EC public key")
    if not isinstance(loaded.curve, ec.SECP256R1):
        raise ValueError("unsupported EC curve")
    loaded.verify(signature, message, ec.ECDSA(hashes.SHA256()))


_SIGNATURE_VERIFIERS = {
    "ed25519": _verify_ed25519_signature,
    "ecdsa-p256-sha256": _verify_ecdsa_p256_signature,
}


def _verify_registered_signature(
    algorithm: str, public_key: str, signature: bytes, message: bytes
) -> None:
    """Dispatch only through the algorithm stored with the registered agent key."""
    verifier = _SIGNATURE_VERIFIERS.get(algorithm)
    if verifier is None:
        raise ValueError("unsupported signing algorithm")
    verifier(public_key, signature, message)


def issue_agent_signing_key(
    session: Session, agent: Agent, *, algorithm: str = "ed25519"
) -> tuple[UUID, str]:
    """Create or rotate a supported signing key; return its private key exactly once."""
    if algorithm == "ed25519":
        private_key = Ed25519PrivateKey.generate()
        raw_private = private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        raw_public = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    elif algorithm == "ecdsa-p256-sha256":
        private_key = ec.generate_private_key(ec.SECP256R1())
        raw_private = private_key.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        raw_public = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    else:
        raise ValueError("unsupported agent signing algorithm")

    key_id = uuid4()
    agent.signing_key_id = key_id
    agent.signing_public_key = _b64url_encode(raw_public)
    agent.signing_key_algorithm = algorithm
    session.flush()
    return key_id, _b64url_encode(raw_private)


def agent_event_signing_message(
    *, key_id: str, timestamp: str, nonce: str, body: bytes
) -> bytes:
    """Return the exact versioned byte sequence an agent must sign."""
    return (
        b"AEGIS-EVENT-V1\n"
        + key_id.encode("ascii")
        + b"\n"
        + timestamp.encode("ascii")
        + b"\n"
        + nonce.encode("ascii")
        + b"\n"
        + body
    )


def verify_agent_event_signature(
    session: Session,
    *,
    agent_id: UUID,
    key_id: str,
    timestamp: str,
    nonce: str,
    signature: str,
    body: bytes,
) -> None:
    """Verify a registered agent signature and atomically reserve its nonce."""
    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Valid signed agent event required",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        parsed_key_id = UUID(key_id)
        if not re.fullmatch(r"[0-9]{10,12}", timestamp):
            raise ValueError("invalid timestamp")
        signed_at = int(timestamp)
        if not re.fullmatch(r"[A-Za-z0-9_-]{16,128}", nonce):
            raise ValueError("invalid nonce")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,2048}", signature):
            raise ValueError("invalid signature encoding")
        signature_bytes = _b64url_decode(signature)
        now = datetime.now(UTC)
        if abs(now.timestamp() - signed_at) > 300:
            raise ValueError("signature timestamp outside allowed clock skew")
    except (ValueError, TypeError):
        raise unauthorized from None

    agent = session.scalar(
        select(Agent).where(
            Agent.id == agent_id,
            Agent.signing_key_id == parsed_key_id,
            Agent.signing_public_key.is_not(None),
            Agent.signing_key_algorithm.is_not(None),
            Agent.revoked_at.is_(None),
        )
    )
    if agent is None:
        raise unauthorized
    try:
        _verify_registered_signature(
            agent.signing_key_algorithm,
            agent.signing_public_key,
            signature_bytes,
            agent_event_signing_message(
                key_id=key_id, timestamp=timestamp, nonce=nonce, body=body
            ),
        )
    except (InvalidSignature, ValueError, TypeError, UnsupportedAlgorithm):
        raise unauthorized from None

    session.execute(
        delete(AgentEventNonce).where(AgentEventNonce.expires_at <= now)
    )
    session.add(
        AgentEventNonce(
            agent_id=agent_id,
            nonce_hash=hashlib.sha256(nonce.encode("ascii")).hexdigest(),
            expires_at=now + timedelta(minutes=10),
        )
    )
    try:
        session.flush()
    except IntegrityError as exc:
        session.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Signed event nonce has already been used",
        ) from exc


def issue_agent_token(
    session: Session, *, organization_id: UUID, name: str
) -> tuple[Agent, str]:
    """Create an agent credential. The plaintext token is returned exactly once."""
    token = secrets.token_urlsafe(32)
    agent = Agent(
        organization_id=organization_id,
        name=name,
        token_hash=hash_token(token),
    )
    session.add(agent)
    session.flush()
    return agent, token


def authenticate_agent(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),  # noqa: B008
    session: Session = Depends(get_db),  # noqa: B008
) -> AuthenticatedAgent:
    """Resolve an active agent and organization from a hashed bearer credential."""
    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Valid agent credentials required",
        headers={"WWW-Authenticate": "Bearer"},
    )
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise unauthorized

    agent = session.scalar(
        select(Agent).where(
            Agent.token_hash == hash_token(credentials.credentials),
            Agent.revoked_at.is_(None),
        )
    )
    if agent is None:
        raise unauthorized

    organization = session.get(Organization, agent.organization_id)
    if organization is None or not organization.is_active:
        raise unauthorized

    return AuthenticatedAgent(
        agent_id=agent.id,
        organization_id=agent.organization_id,
    )


def resolve_operator(
    session: Session, token: str, organization_id: UUID
) -> AuthenticatedOperator:
    """Authenticate an operator and prove active membership in the selected tenant."""
    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Valid operator credentials required",
        headers={"WWW-Authenticate": "Bearer"},
    )
    operator = session.scalar(
        select(Operator).where(
            Operator.token_hash == hash_token(token),
            Operator.is_active.is_(True),
            Operator.revoked_at.is_(None),
        )
    )
    if operator is None:
        raise unauthorized

    organization = session.get(Organization, organization_id)
    membership = session.scalar(
        select(OrganizationMembership).where(
            OrganizationMembership.operator_id == operator.id,
            OrganizationMembership.organization_id == organization_id,
            OrganizationMembership.is_active.is_(True),
        )
    )
    if organization is None or not organization.is_active or membership is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Active membership in the selected organization is required",
        )

    return AuthenticatedOperator(
        operator_id=operator.id,
        organization_id=organization_id,
        role=membership.role,
    )


def authenticate_operator(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),  # noqa: B008
    organization_id: UUID = Header(alias="X-AEGIS-Organization"),  # noqa: B008
    session: Session = Depends(get_db),  # noqa: B008
) -> AuthenticatedOperator:
    """Authenticate a human token against an explicitly selected active membership."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Valid operator credentials required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return resolve_operator(session, credentials.credentials, organization_id)


def require_operator_permission(permission: Permission | str):
    """Build a FastAPI dependency enforcing a permission on verified membership."""

    def dependency(
        operator: AuthenticatedOperator = Depends(authenticate_operator),  # noqa: B008
    ) -> AuthenticatedOperator:
        try:
            require_permission(operator.role, permission)
        except AuthorizationDenied as exc:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Operator is not authorized for this action",
            ) from exc
        return operator

    return dependency
