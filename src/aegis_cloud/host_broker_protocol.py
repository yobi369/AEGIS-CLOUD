"""Non-privileged host-broker wire contracts and request admission validation.

This module does not open sockets, manage keys, persist nonces, launch processes,
or mutate host resources. Signature verification and replay persistence are
explicit injected interfaces so production implementations can be reviewed separately.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, field_validator

from aegis_cloud.sandbox_runtime import SandboxJobSpec


class BrokerProtocolError(ValueError):
    """Raised when a broker request violates the protocol contract."""


class BrokerAuthorizationEnvelope(BaseModel):
    """Authorization claims bound to one exact tenant-scoped typed job request."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    protocol_version: str = Field(pattern=r"^v[1-9][0-9]*$")
    audience: str = Field(min_length=1, max_length=120)
    key_id: str = Field(min_length=1, max_length=120)
    tenant_id: UUID
    request_id: UUID
    proposal_id: UUID
    action: str = Field(min_length=1, max_length=80)
    target_ref: UUID
    policy_version: str = Field(min_length=1, max_length=80)
    nonce: UUID
    issued_at: datetime
    expires_at: datetime
    signature: str = Field(pattern=r"^[A-Za-z0-9_-]{43,128}$")

    @field_validator("issued_at", "expires_at")
    @classmethod
    def timestamps_must_be_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("authorization timestamps must be timezone-aware")
        return value


class BrokerJobRequest(BaseModel):
    """Versioned envelope plus a bounded job spec; no arbitrary process inputs."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    envelope: BrokerAuthorizationEnvelope
    job: SandboxJobSpec
    idempotency_key: UUID


class BrokerRequestReceipt(BaseModel):
    """Non-secret receipt returned by a future broker protocol implementation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: UUID
    job_id: UUID
    request_fingerprint: str = Field(pattern=r"^[a-f0-9]{64}$")
    accepted_at: datetime
    state: str = Field(pattern=r"^(accepted|rejected|indeterminate)$")

    @field_validator("accepted_at")
    @classmethod
    def accepted_at_must_be_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("accepted_at must be timezone-aware")
        return value


@dataclass(frozen=True)
class TrustedAuthorizationKey:
    """Public-key trust metadata bound to one tenant and audience."""

    tenant_id: UUID
    audience: str
    public_key: bytes
    valid_from: datetime
    valid_until: datetime
    revoked_at: datetime | None = None


class AuthorizationVerifier(Protocol):
    """Injected verifier; trusted public keys are scoped to tenant and audience."""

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
        """Verify signature and key scope, validity interval, and revocation state."""


class Ed25519AuthorizationVerifier:
    """Verify Ed25519 requests using a caller-provisioned tenant-scoped keyring."""

    def __init__(
        self,
        trusted_public_keys: Mapping[tuple[UUID, str], TrustedAuthorizationKey],
    ) -> None:
        self._trusted_public_keys = dict(trusted_public_keys)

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
        trusted_key = self._trusted_public_keys.get((tenant_id, key_id))
        if trusted_key is None:
            return False
        if trusted_key.tenant_id != tenant_id or trusted_key.audience != audience:
            return False
        if trusted_key.revoked_at is not None:
            return False
        if issued_at < trusted_key.valid_from or expires_at > trusted_key.valid_until:
            return False
        if len(trusted_key.public_key) != 32:
            return False
        try:
            public_key = Ed25519PublicKey.from_public_bytes(trusted_key.public_key)
            signature_bytes = base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4))
            public_key.verify(signature_bytes, message)
        except (InvalidSignature, ValueError, binascii.Error):
            return False
        return True

class BrokerRequestSigner(Protocol):
    """External signer interface; private-key custody is never held by this module."""

    def sign(self, key_id: str, message: bytes) -> bytes:
        """Return a signature from an external KMS/HSM or separately held signer."""


def sign_broker_request(
    request: BrokerJobRequest,
    *,
    signer: BrokerRequestSigner,
) -> BrokerJobRequest:
    """Sign the complete canonical request and return a new immutable request."""
    payload = canonical_broker_request_payload(request)
    signature = signer.sign(request.envelope.key_id, payload)
    if len(signature) != 64:
        raise BrokerProtocolError("Ed25519 signer returned a malformed signature")
    encoded = base64.urlsafe_b64encode(signature).decode("ascii").rstrip("=")
    return request.model_copy(
        update={
            "envelope": request.envelope.model_copy(
                update={"signature": encoded}
            )
        }
    )


class ReplayStore(Protocol):
    """Injected durable nonce store; implementations must provide atomic uniqueness."""

    def consume(self, *, scope_id: str, key_id: str, nonce: UUID, expires_at: datetime) -> bool:
        """Atomically record an unused nonce, returning false for replay."""


def canonical_authorization_payload(
    envelope: BrokerAuthorizationEnvelope,
) -> bytes:
    """Serialize signed claims deterministically, excluding the signature itself."""
    claims = envelope.model_dump(mode="json", exclude={"signature"})
    return json.dumps(
        claims, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def canonical_broker_request_payload(request: BrokerJobRequest) -> bytes:
    """Serialize every authorized request field, including the complete job spec.

    A signature over envelope claims alone is insufficient: it would permit an
    intermediary to alter resource limits or the pinned image digest while
    retaining a valid envelope signature. This payload binds those fields and
    the idempotency key to the authorization decision.
    """
    payload = {
        "envelope": request.envelope.model_dump(mode="json", exclude={"signature"}),
        "job": request.job.model_dump(mode="json"),
        "idempotency_key": str(request.idempotency_key),
    }
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def broker_request_fingerprint(request: BrokerJobRequest) -> str:
    """Hash canonical request content for idempotency conflict detection."""
    payload = {
        "envelope": request.envelope.model_dump(mode="json", exclude={"signature"}),
        "job": request.job.model_dump(mode="json"),
        "idempotency_key": str(request.idempotency_key),
    }
    encoded = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


def validate_broker_request(
    request: BrokerJobRequest,
    *,
    verifier: AuthorizationVerifier,
    replay_store: ReplayStore,
    expected_audience: str,
    now: datetime | None = None,
    maximum_lifetime: timedelta = timedelta(minutes=5),
    allowed_clock_skew: timedelta = timedelta(seconds=30),
) -> str:
    """Validate claims, signature, job binding, and nonce uniqueness.

    This is a pure protocol boundary around injected verifier/store interfaces.
    It is not a broker daemon and does not provide durable replay protection unless
    the supplied ReplayStore implementation does so atomically.
    """
    current = now or datetime.now(UTC)
    if current.tzinfo is None or current.utcoffset() is None:
        raise BrokerProtocolError("validation time must be timezone-aware")
    if maximum_lifetime <= timedelta(0) or allowed_clock_skew < timedelta(0):
        raise BrokerProtocolError("protocol time bounds are invalid")

    envelope = request.envelope
    job = request.job
    if envelope.protocol_version != "v1":
        raise BrokerProtocolError("unsupported broker protocol version")
    if envelope.audience != expected_audience:
        raise BrokerProtocolError("authorization audience mismatch")
    if envelope.tenant_id != job.tenant_id:
        raise BrokerProtocolError("tenant binding mismatch")
    if envelope.request_id != job.request_id:
        raise BrokerProtocolError("request binding mismatch")
    if envelope.action != job.action:
        raise BrokerProtocolError("action binding mismatch")
    if envelope.target_ref != job.target_ref:
        raise BrokerProtocolError("target binding mismatch")
    if envelope.policy_version != job.policy_version:
        raise BrokerProtocolError("policy version binding mismatch")
    if envelope.expires_at <= envelope.issued_at:
        raise BrokerProtocolError("authorization expiry must follow issue time")
    if envelope.expires_at - envelope.issued_at > maximum_lifetime:
        raise BrokerProtocolError("authorization lifetime exceeds configured maximum")
    if envelope.issued_at > current + allowed_clock_skew:
        raise BrokerProtocolError("authorization is not yet valid")
    if envelope.expires_at < current - allowed_clock_skew:
        raise BrokerProtocolError("authorization has expired")

    signed_payload = canonical_broker_request_payload(request)
    if not verifier.verify(
        envelope.key_id,
        signed_payload,
        envelope.signature,
        tenant_id=envelope.tenant_id,
        audience=envelope.audience,
        issued_at=envelope.issued_at,
        expires_at=envelope.expires_at,
    ):
        raise BrokerProtocolError("authorization signature is invalid")
    if not replay_store.consume(
        scope_id=f"tenant:{envelope.tenant_id}",
        key_id=envelope.key_id,
        nonce=envelope.nonce,
        expires_at=envelope.expires_at,
    ):
        raise BrokerProtocolError("authorization nonce has already been used")

    return broker_request_fingerprint(request)
