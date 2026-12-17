"""Signed, freshness-bounded host resource inventory attestations for recovery.

This module verifies evidence from a separately reviewed observer. It does not
collect host state, delete resources, clear quarantine, or reconcile job state.
"""
from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Protocol
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlalchemy.orm import Session

from aegis_cloud.sql_broker_replay_store import SqlBrokerReplayStore


class BrokerRecoveryAttestationError(ValueError):
    """Raised when signed host inventory evidence cannot be trusted."""


class RecoveryProbeKind(StrEnum):
    PROCESSES = "processes"
    CGROUPS = "cgroups"
    NETWORK_NAMESPACES = "network_namespaces"
    TAP_DEVICES = "tap_devices"
    JOB_DIRECTORIES = "job_directories"
    WRITABLE_OVERLAYS = "writable_overlays"


_REQUIRED_PROBES = frozenset(RecoveryProbeKind)
MAX_RECOVERY_INVENTORY_RESOURCES_PER_PROBE = 256
MAX_RECOVERY_INVENTORY_PAYLOAD_BYTES = 512 * 1024


class RecoveryInventoryResource(BaseModel):
    """One observed resource with explicit ownership claims from the observer."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    resource_id: str = Field(min_length=1, max_length=256)
    owner_tenant_id: UUID | None = None
    owner_job_id: UUID | None = None
    owner_launch_attempt_id: UUID | None = None
    owner_host_ref: str | None = Field(default=None, max_length=160)
    process_start_identity: str | None = Field(default=None, max_length=160)


class RecoveryInventoryProbe(BaseModel):
    """Completeness claim for one required host resource namespace."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: RecoveryProbeKind
    complete: bool = Field(strict=True)
    resources: tuple[RecoveryInventoryResource, ...] = Field(
        default=(), max_length=MAX_RECOVERY_INVENTORY_RESOURCES_PER_PROBE
    )
    error_code: str | None = Field(default=None, min_length=1, max_length=120)

    @model_validator(mode="after")
    def validate_probe_result(self):
        if self.complete and self.error_code is not None:
            raise ValueError("complete recovery probe cannot include an error code")
        if not self.complete and self.error_code is None:
            raise ValueError("incomplete recovery probe requires an error code")
        resource_ids = [item.resource_id for item in self.resources]
        if len(resource_ids) != len(set(resource_ids)):
            raise ValueError("recovery probe contains duplicate resource IDs")
        return self


class BrokerRecoveryInventoryAttestation(BaseModel):
    """Short-lived Ed25519 signature over a complete job/attempt host inventory."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tenant_id: UUID
    job_id: UUID
    launch_attempt_id: UUID
    host_ref: str = Field(min_length=1, max_length=160)
    observer_id: str = Field(min_length=1, max_length=120)
    key_id: str = Field(min_length=1, max_length=120)
    challenge: UUID
    observed_at: datetime
    issued_at: datetime
    expires_at: datetime
    probes: tuple[RecoveryInventoryProbe, ...] = Field(max_length=len(_REQUIRED_PROBES))
    signature: str = Field(pattern=r"^[A-Za-z0-9_-]{86}$")

    @field_validator("observed_at", "issued_at", "expires_at")
    @classmethod
    def timestamps_must_be_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("recovery inventory timestamps must be timezone-aware")
        return value.astimezone(UTC)

    @model_validator(mode="after")
    def validate_probe_coverage(self):
        kinds = [probe.kind for probe in self.probes]
        if len(kinds) != len(set(kinds)):
            raise ValueError("recovery inventory contains duplicate probe kinds")
        if set(kinds) != _REQUIRED_PROBES:
            raise ValueError("recovery inventory must include every required probe kind")
        return self


class RecoveryInventoryChallengeStore(Protocol):
    """One-time challenge consumer; production implementations must be durable."""

    def consume(
        self,
        *,
        scope_id: str,
        key_id: str,
        nonce: UUID,
        expires_at: datetime,
    ) -> bool:
        """Atomically consume a challenge once for this host/job/attempt/observer."""


class SqlBrokerRecoveryInventoryChallengeStore:
    """Durably consume recovery challenges using the PostgreSQL replay-nonce table.

    A dedicated session commits the nonce before verification returns. This
    prevents a caller's surrounding transaction rollback from making a
    successfully verified challenge reusable.
    """

    def __init__(self, session_factory: Callable[[], Session]) -> None:
        self._session_factory = session_factory

    def consume(
        self,
        *,
        scope_id: str,
        key_id: str,
        nonce: UUID,
        expires_at: datetime,
    ) -> bool:
        with self._session_factory() as session:
            consumed = SqlBrokerReplayStore(session).consume(
                scope_id=scope_id,
                key_id=key_id,
                nonce=nonce,
                expires_at=expires_at,
            )
            if consumed:
                session.commit()
            return consumed


class TrustedRecoveryObserverKey(BaseModel):
    """Public key pinned to the observer identity it is authorized to represent."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    observer_id: str = Field(min_length=1, max_length=120)
    public_key: bytes = Field(min_length=32, max_length=32)


class RecoveryInventorySigner(Protocol):
    """External signer interface; private key custody remains outside AEGIS."""

    def sign(self, *, key_id: str, payload: bytes) -> bytes:
        """Sign canonical resource inventory bytes."""


class VerifiedRecoveryInventory(BaseModel):
    """Verified inventory facts; this report never authorizes resource cleanup."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tenant_id: UUID
    job_id: UUID
    launch_attempt_id: UUID
    host_ref: str
    observer_id: str
    key_id: str
    observed_at: datetime
    verified_at: datetime
    inventory_complete: bool
    resource_count: int = Field(ge=0)
    resource_absence_confirmed: bool
    all_resources_match_job: bool
    ownership_ambiguous: bool


def canonical_recovery_inventory_payload(
    *,
    tenant_id: UUID,
    job_id: UUID,
    launch_attempt_id: UUID,
    host_ref: str,
    observer_id: str,
    key_id: str,
    challenge: UUID,
    observed_at: datetime,
    issued_at: datetime,
    expires_at: datetime,
    probes: tuple[RecoveryInventoryProbe, ...],
) -> bytes:
    """Serialize every identity, timestamp, probe and resource claim deterministically."""
    probe_kinds = [probe.kind for probe in probes]
    if len(probe_kinds) != len(set(probe_kinds)):
        raise BrokerRecoveryAttestationError(
            "recovery inventory contains duplicate probe kinds"
        )
    if set(probe_kinds) != _REQUIRED_PROBES:
        raise BrokerRecoveryAttestationError(
            "recovery inventory must include exactly one of each required probe kind"
        )
    for value in (observed_at, issued_at, expires_at):
        if value.tzinfo is None or value.utcoffset() is None:
            raise BrokerRecoveryAttestationError(
                "recovery inventory timestamps must be timezone-aware"
            )
    payload = {
        "format_version": "v1",
        "tenant_id": str(tenant_id),
        "job_id": str(job_id),
        "launch_attempt_id": str(launch_attempt_id),
        "host_ref": host_ref,
        "observer_id": observer_id,
        "key_id": key_id,
        "challenge": str(challenge),
        "observed_at": observed_at.astimezone(UTC).isoformat(),
        "issued_at": issued_at.astimezone(UTC).isoformat(),
        "expires_at": expires_at.astimezone(UTC).isoformat(),
        "probes": [
            probe.model_dump(mode="json")
            for probe in sorted(probes, key=lambda item: item.kind.value)
        ],
    }
    encoded = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")
    if len(encoded) > MAX_RECOVERY_INVENTORY_PAYLOAD_BYTES:
        raise BrokerRecoveryAttestationError(
            "recovery inventory payload exceeds the bounded size limit"
        )
    return encoded


def create_broker_recovery_inventory_attestation(
    *,
    tenant_id: UUID,
    job_id: UUID,
    launch_attempt_id: UUID,
    host_ref: str,
    observer_id: str,
    key_id: str,
    challenge: UUID,
    probes: tuple[RecoveryInventoryProbe, ...],
    signer: RecoveryInventorySigner,
    observed_at: datetime | None = None,
    issued_at: datetime | None = None,
    expires_at: datetime | None = None,
) -> BrokerRecoveryInventoryAttestation:
    """Ask an external signer to attest to the exact job-scoped inventory."""
    for value in (issued_at, observed_at, expires_at):
        if value is not None and (value.tzinfo is None or value.utcoffset() is None):
            raise BrokerRecoveryAttestationError(
                "recovery inventory timestamps must be timezone-aware"
            )
    issued = (issued_at or datetime.now(UTC)).astimezone(UTC)
    observed = (observed_at or issued).astimezone(UTC)
    expires = (expires_at or issued + timedelta(minutes=2)).astimezone(UTC)
    if expires <= issued or expires > issued + timedelta(minutes=5):
        raise BrokerRecoveryAttestationError(
            "recovery inventory validity must be positive and no longer than five minutes"
        )
    if observed > issued:
        raise BrokerRecoveryAttestationError(
            "recovery inventory cannot be observed after attestation issuance"
        )
    payload = canonical_recovery_inventory_payload(
        tenant_id=tenant_id,
        job_id=job_id,
        launch_attempt_id=launch_attempt_id,
        host_ref=host_ref,
        observer_id=observer_id,
        key_id=key_id,
        challenge=challenge,
        observed_at=observed,
        issued_at=issued,
        expires_at=expires,
        probes=probes,
    )
    signature = signer.sign(key_id=key_id, payload=payload)
    if len(signature) != 64:
        raise BrokerRecoveryAttestationError(
            "recovery observer returned a malformed Ed25519 signature"
        )
    encoded = base64.urlsafe_b64encode(signature).decode("ascii").rstrip("=")
    return BrokerRecoveryInventoryAttestation(
        tenant_id=tenant_id,
        job_id=job_id,
        launch_attempt_id=launch_attempt_id,
        host_ref=host_ref,
        observer_id=observer_id,
        key_id=key_id,
        challenge=challenge,
        observed_at=observed,
        issued_at=issued,
        expires_at=expires,
        probes=probes,
        signature=encoded,
    )


class Ed25519BrokerRecoveryInventoryVerifier:
    """Verify observer signatures against independently provisioned public keys."""

    def __init__(
        self,
        trusted_observer_keys: Mapping[str, TrustedRecoveryObserverKey],
    ) -> None:
        self._trusted_observer_keys = dict(trusted_observer_keys)

    def verify(
        self,
        attestation: BrokerRecoveryInventoryAttestation,
        *,
        expected_tenant_id: UUID,
        expected_job_id: UUID,
        expected_launch_attempt_id: UUID,
        expected_host_ref: str,
        expected_observer_id: str,
        expected_challenge: UUID,
        challenge_store: RecoveryInventoryChallengeStore,
        now: datetime | None = None,
        maximum_inventory_age: timedelta = timedelta(minutes=2),
        maximum_future_skew: timedelta = timedelta(seconds=30),
    ) -> VerifiedRecoveryInventory:
        current = now or datetime.now(UTC)
        if current.tzinfo is None or current.utcoffset() is None:
            raise BrokerRecoveryAttestationError("verification time must be timezone-aware")
        current = current.astimezone(UTC)
        if (
            maximum_inventory_age <= timedelta(0)
            or maximum_inventory_age > timedelta(minutes=2)
            or maximum_future_skew < timedelta(0)
            or maximum_future_skew > timedelta(seconds=30)
        ):
            raise BrokerRecoveryAttestationError(
                "recovery inventory freshness bounds may be tightened but not relaxed"
            )

        expected_identity = (
            attestation.tenant_id == expected_tenant_id
            and attestation.job_id == expected_job_id
            and attestation.launch_attempt_id == expected_launch_attempt_id
            and attestation.host_ref == expected_host_ref
            and attestation.observer_id == expected_observer_id
        )
        if not expected_identity:
            raise BrokerRecoveryAttestationError(
                "recovery inventory identity does not match the outstanding job attempt"
            )
        if attestation.challenge != expected_challenge:
            raise BrokerRecoveryAttestationError("recovery inventory challenge does not match")
        if attestation.issued_at > current + maximum_future_skew:
            raise BrokerRecoveryAttestationError("recovery inventory is issued in the future")
        if attestation.expires_at <= current:
            raise BrokerRecoveryAttestationError("recovery inventory attestation has expired")
        if attestation.expires_at <= attestation.issued_at:
            raise BrokerRecoveryAttestationError("recovery inventory validity is not positive")
        if attestation.expires_at > attestation.issued_at + timedelta(minutes=5):
            raise BrokerRecoveryAttestationError("recovery inventory validity exceeds five minutes")
        if attestation.observed_at > attestation.issued_at:
            raise BrokerRecoveryAttestationError("recovery inventory postdates its attestation")
        if attestation.observed_at > current + maximum_future_skew:
            raise BrokerRecoveryAttestationError("recovery inventory is from the future")
        if current - attestation.observed_at > maximum_inventory_age:
            raise BrokerRecoveryAttestationError("recovery inventory is stale")

        trusted_key = self._trusted_observer_keys.get(attestation.key_id)
        if trusted_key is None or trusted_key.observer_id != expected_observer_id:
            raise BrokerRecoveryAttestationError(
                "recovery observer key is not trusted for this observer"
            )
        public_key_bytes = trusted_key.public_key
        try:
            signature = base64.urlsafe_b64decode(
                attestation.signature + "=" * (-len(attestation.signature) % 4)
            )
            payload = canonical_recovery_inventory_payload(
                tenant_id=attestation.tenant_id,
                job_id=attestation.job_id,
                launch_attempt_id=attestation.launch_attempt_id,
                host_ref=attestation.host_ref,
                observer_id=attestation.observer_id,
                key_id=attestation.key_id,
                challenge=attestation.challenge,
                observed_at=attestation.observed_at,
                issued_at=attestation.issued_at,
                expires_at=attestation.expires_at,
                probes=attestation.probes,
            )
            Ed25519PublicKey.from_public_bytes(public_key_bytes).verify(
                signature, payload
            )
        except (InvalidSignature, ValueError) as exc:
            raise BrokerRecoveryAttestationError(
                "recovery inventory signature is invalid"
            ) from exc

        challenge_scope = hashlib.sha256(
            (
                f"{attestation.tenant_id}:{attestation.job_id}:"
                f"{attestation.launch_attempt_id}:{attestation.host_ref}:"
                f"{attestation.observer_id}:{attestation.key_id}"
            ).encode()
        ).hexdigest()
        try:
            consumed = challenge_store.consume(
                scope_id=f"broker-recovery:{challenge_scope}",
                key_id=f"broker-recovery-inventory:{challenge_scope}",
                nonce=attestation.challenge,
                expires_at=attestation.expires_at,
            )
        except Exception as exc:
            raise BrokerRecoveryAttestationError(
                "recovery inventory challenge store is unavailable"
            ) from exc
        if not consumed:
            raise BrokerRecoveryAttestationError(
                "recovery inventory challenge has already been consumed"
            )

        inventory_complete = all(probe.complete for probe in attestation.probes)
        resources = [
            (probe.kind, resource)
            for probe in attestation.probes
            for resource in probe.resources
        ]
        all_resources_match_job = all(
            resource.owner_tenant_id == expected_tenant_id
            and resource.owner_job_id == expected_job_id
            and resource.owner_launch_attempt_id == expected_launch_attempt_id
            and resource.owner_host_ref == expected_host_ref
            and (
                kind != RecoveryProbeKind.PROCESSES
                or bool(resource.process_start_identity)
            )
            for kind, resource in resources
        )
        resource_absence_confirmed = inventory_complete and not resources
        ownership_ambiguous = not inventory_complete or (
            bool(resources) and not all_resources_match_job
        )
        return VerifiedRecoveryInventory(
            tenant_id=expected_tenant_id,
            job_id=expected_job_id,
            launch_attempt_id=expected_launch_attempt_id,
            host_ref=expected_host_ref,
            observer_id=attestation.observer_id,
            key_id=attestation.key_id,
            observed_at=attestation.observed_at,
            verified_at=current,
            inventory_complete=inventory_complete,
            resource_count=len(resources),
            resource_absence_confirmed=resource_absence_confirmed,
            all_resources_match_job=all_resources_match_job,
            ownership_ambiguous=ownership_ambiguous,
        )
