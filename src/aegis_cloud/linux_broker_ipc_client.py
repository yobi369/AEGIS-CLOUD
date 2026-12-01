"""Unix-domain socket client with durable reconciliation for uncertain delivery."""

from __future__ import annotations

import json
import socket
from collections.abc import Callable, Iterable
from enum import StrEnum
from pathlib import Path
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from aegis_cloud.broker_ipc_protocol import (
    BrokerIPCProtocolError,
    encode_broker_request_frame,
    validate_broker_peer,
)
from aegis_cloud.broker_job_state import (
    BrokerIdempotencyConflict,
    BrokerJobState,
)
from aegis_cloud.host_broker_protocol import BrokerJobRequest, broker_request_fingerprint
from aegis_cloud.linux_broker_peer_credentials import read_linux_unix_peer_credentials
from aegis_cloud.sql_broker_job_store import SqlBrokerJobStore

MAX_BROKER_RESPONSE_BYTES = 4_096
SessionFactory = Callable[[], Session]


class BrokerIPCClientError(RuntimeError):
    """Base class for broker IPC client failures."""


class BrokerIPCTransportError(BrokerIPCClientError):
    """The client could not establish a connection before sending the request."""


class BrokerIPCRejected(BrokerIPCClientError):
    """The authenticated broker explicitly rejected the request."""

    def __init__(self, code: str) -> None:
        super().__init__("broker rejected request")
        self.code = code


class BrokerDeliveryUnknown(BrokerIPCClientError):
    """The request may have reached the broker but durable outcome is unavailable."""


class BrokerIPCDisposition(StrEnum):
    CREATED = "created"
    REPLAYED = "replayed"
    RECONCILED = "reconciled"


class BrokerIPCSubmissionResult(BaseModel):
    """Durable broker job receipt returned or reconstructed after lost acknowledgement."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tenant_id: UUID
    request_id: UUID
    idempotency_key: UUID
    job_id: UUID
    state: BrokerJobState
    revision: int = Field(ge=0)
    disposition: BrokerIPCDisposition
    reconciled_after_lost_ack: bool


def _recv_exact(connection: socket.socket, size: int) -> bytes:
    if type(size) is not int or size < 0:
        raise BrokerIPCProtocolError("broker IPC response read size is invalid")
    chunks = bytearray()
    while len(chunks) < size:
        chunk = connection.recv(size - len(chunks))
        if not chunk:
            raise BrokerIPCProtocolError("broker IPC response closed mid-frame")
        chunks.extend(chunk)
    return bytes(chunks)


def _decode_response(connection: socket.socket) -> dict[str, Any]:
    header = _recv_exact(connection, 4)
    size = int.from_bytes(header, "big")
    if size < 1 or size > MAX_BROKER_RESPONSE_BYTES:
        raise BrokerIPCProtocolError("broker IPC response frame length is invalid")
    body = _recv_exact(connection, size)
    try:
        decoded = json.loads(
            body.decode("utf-8", errors="strict"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise BrokerIPCProtocolError("broker IPC response is not valid JSON") from exc
    if not isinstance(decoded, dict):
        raise BrokerIPCProtocolError("broker IPC response must be a JSON object")
    return decoded


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise BrokerIPCProtocolError("broker IPC response contains duplicate keys")
        result[key] = value
    return result


def _reject_non_finite(value: str) -> None:
    raise BrokerIPCProtocolError("broker IPC response contains a non-finite number")


def _accepted_result(
    response: dict[str, Any], request: BrokerJobRequest
) -> BrokerIPCSubmissionResult:
    expected_keys = {
        "status", "request_id", "job_id", "disposition", "state", "revision"
    }
    if set(response) != expected_keys or response.get("status") != "accepted":
        raise BrokerIPCProtocolError("broker IPC acceptance response schema is invalid")
    try:
        request_id = UUID(response["request_id"])
        job_id = UUID(response["job_id"])
        disposition = BrokerIPCDisposition(response["disposition"])
        state = BrokerJobState(response["state"])
        revision = response["revision"]
        if type(revision) is not int or revision < 0:
            raise ValueError("revision is invalid")
    except (KeyError, TypeError, ValueError) as exc:
        raise BrokerIPCProtocolError("broker IPC acceptance response fields are invalid") from exc
    if request_id != request.envelope.request_id:
        raise BrokerIPCProtocolError("broker IPC response request identity does not match")
    if disposition == BrokerIPCDisposition.RECONCILED:
        raise BrokerIPCProtocolError("broker must not send client-only reconciliation disposition")
    return BrokerIPCSubmissionResult(
        tenant_id=request.envelope.tenant_id,
        request_id=request_id,
        idempotency_key=request.idempotency_key,
        job_id=job_id,
        state=state,
        revision=revision,
        disposition=disposition,
        reconciled_after_lost_ack=False,
    )


def _lookup_record(
    request: BrokerJobRequest,
    *,
    session_factory: SessionFactory,
):
    """Read and fingerprint-check a tenant-scoped reservation in a fresh session."""
    try:
        with session_factory() as session:
            record = SqlBrokerJobStore(session).get_by_idempotency_key(
                tenant_id=request.envelope.tenant_id,
                idempotency_key=request.idempotency_key,
            )
    except Exception as exc:
        raise BrokerDeliveryUnknown(
            "durable broker reservation lookup is unavailable"
        ) from exc

    if (
        record is not None
        and record.request_fingerprint != broker_request_fingerprint(request)
    ):
        raise BrokerIdempotencyConflict(
            "broker idempotency key is already bound to a different request"
        )
    return record


def _lookup_matching_record(
    request: BrokerJobRequest,
    *,
    session_factory: SessionFactory,
):
    record = _lookup_record(request, session_factory=session_factory)
    if record is None:
        raise BrokerDeliveryUnknown("no committed broker reservation is currently visible")
    return record


def _result_from_record(
    record,
    *,
    disposition: BrokerIPCDisposition,
    reconciled: bool,
) -> BrokerIPCSubmissionResult:
    return BrokerIPCSubmissionResult(
        tenant_id=record.tenant_id,
        request_id=record.request_id,
        idempotency_key=record.idempotency_key,
        job_id=record.job_id,
        state=record.state,
        revision=record.revision,
        disposition=disposition,
        reconciled_after_lost_ack=reconciled,
    )


def _reconcile_uncertain_delivery(
    request: BrokerJobRequest,
    *,
    session_factory: SessionFactory,
) -> BrokerIPCSubmissionResult:
    """Resolve uncertain delivery from durable state; never re-admit or retry."""
    try:
        record = _lookup_matching_record(request, session_factory=session_factory)
    except BrokerDeliveryUnknown as exc:
        raise BrokerDeliveryUnknown(
            "broker acknowledgement was lost and durable reconciliation is unavailable"
        ) from exc
    return _result_from_record(
        record,
        disposition=BrokerIPCDisposition.RECONCILED,
        reconciled=True,
    )


def _verify_acknowledged_delivery(
    response: dict[str, Any],
    request: BrokerJobRequest,
    *,
    session_factory: SessionFactory,
) -> BrokerIPCSubmissionResult:
    """Cross-check a broker acknowledgement against the committed SQL reservation."""
    acknowledgement = _accepted_result(response, request)
    record = _lookup_matching_record(request, session_factory=session_factory)
    if (
        record.job_id != acknowledgement.job_id
        or record.request_id != acknowledgement.request_id
        or record.revision < acknowledgement.revision
    ):
        raise BrokerDeliveryUnknown(
            "broker acknowledgement does not match the committed reservation"
        )
    return _result_from_record(
        record,
        disposition=acknowledgement.disposition,
        reconciled=False,
    )


def _resolve_broker_rejection(
    response: dict[str, Any],
    request: BrokerJobRequest,
    *,
    session_factory: SessionFactory,
) -> BrokerIPCSubmissionResult:
    """Treat rejection as definitive only when no matching commit exists."""
    if set(response) != {"status", "code"} or not isinstance(response.get("code"), str):
        raise BrokerIPCProtocolError("broker rejection response schema is invalid")
    record = _lookup_record(request, session_factory=session_factory)
    if record is not None:
        # A commit may have succeeded even if the broker's commit call lost its
        # connection before it could observe the outcome and sent a rejection.
        return _result_from_record(
            record,
            disposition=BrokerIPCDisposition.RECONCILED,
            reconciled=True,
        )
    raise BrokerIPCRejected(response["code"])


def submit_broker_request(
    request: BrokerJobRequest,
    *,
    socket_path: str | Path,
    session_factory: SessionFactory,
    expected_broker_uid: int,
    allowed_broker_gids: Iterable[int] | None = None,
    timeout_seconds: float = 5.0,
) -> BrokerIPCSubmissionResult:
    """Submit once and reconcile from PostgreSQL if acknowledgement is uncertain.

    A connect failure occurs before request bytes are sent and raises a transport
    error. Once sendall begins, any write/read/protocol failure is treated as
    uncertain delivery and resolved through a fresh tenant-scoped SQL lookup.
    This function never retries admission or consumes another authorization nonce.
    """
    path = Path(socket_path)
    if not path.is_absolute() or len(path.as_posix().encode("utf-8")) > 107:
        raise BrokerIPCProtocolError("broker IPC socket path must be absolute and bounded")
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, (int, float))
        or not 0.1 <= timeout_seconds <= 60
    ):
        raise BrokerIPCProtocolError("broker IPC client timeout is invalid")

    if type(expected_broker_uid) is not int or expected_broker_uid < 0:
        raise BrokerIPCProtocolError("expected broker service UID is invalid")
    frame = encode_broker_request_frame(request)
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    connection.settimeout(float(timeout_seconds))
    try:
        try:
            connection.connect(str(path))
        except (OSError, TimeoutError) as exc:
            raise BrokerIPCTransportError(
                "could not connect to the local broker before request delivery"
            ) from exc

        try:
            credentials = read_linux_unix_peer_credentials(connection)
            validate_broker_peer(
                credentials,
                expected_uid=expected_broker_uid,
                allowed_gids=allowed_broker_gids,
            )
        except BrokerIPCProtocolError as exc:
            raise BrokerIPCTransportError(
                "connected Unix socket peer is not the trusted broker service"
            ) from exc

        try:
            # A partial send may have reached the broker; reconcile on any failure.
            connection.sendall(frame)
            response = _decode_response(connection)
            if response.get("status") == "rejected":
                return _resolve_broker_rejection(
                    response, request, session_factory=session_factory
                )
            return _verify_acknowledged_delivery(
                response, request, session_factory=session_factory
            )
        except BrokerIPCRejected:
            raise
        except (OSError, TimeoutError, BrokerIPCProtocolError):
            return _reconcile_uncertain_delivery(
                request, session_factory=session_factory
            )
    finally:
        connection.close()
