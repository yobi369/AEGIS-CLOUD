"""Bounded local broker IPC framing and peer-identity policy primitives.

This module does not create sockets or read operating-system peer credentials.
A future Unix-domain socket adapter must obtain SO_PEERCRED from the kernel
and pass those values to validate_broker_peer before parsing a request.
"""

import json
from collections.abc import Iterable
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from aegis_cloud.host_broker_protocol import BrokerJobRequest

MAX_BROKER_FRAME_BYTES = 65_536
_FRAME_HEADER_BYTES = 4


class BrokerIPCProtocolError(ValueError):
    """Raised when an IPC frame or peer identity violates the wire contract."""


class BrokerPeerCredentials(BaseModel):
    """Kernel-reported Unix peer credentials; caller-supplied values are untrusted."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    uid: int = Field(strict=True, ge=0)
    gid: int = Field(strict=True, ge=0)
    pid: int = Field(strict=True, gt=0)


def validate_broker_peer(
    credentials: BrokerPeerCredentials,
    *,
    expected_uid: int,
    allowed_gids: Iterable[int] | None = None,
) -> None:
    """Require the exact API service UID and, optionally, an allowlisted group."""
    if type(expected_uid) is not int or expected_uid < 0:
        raise BrokerIPCProtocolError("expected broker peer UID is invalid")
    if credentials.uid != expected_uid:
        raise BrokerIPCProtocolError("broker IPC peer UID is not authorized")
    if allowed_gids is not None:
        permitted_gids = frozenset(allowed_gids)
        if any(type(gid) is not int or gid < 0 for gid in permitted_gids):
            raise BrokerIPCProtocolError("allowed broker peer GIDs are invalid")
        if credentials.gid not in permitted_gids:
            raise BrokerIPCProtocolError("broker IPC peer GID is not authorized")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise BrokerIPCProtocolError("broker IPC JSON contains duplicate object keys")
        result[key] = value
    return result


def _reject_non_finite(value: str) -> None:
    raise BrokerIPCProtocolError("broker IPC JSON contains a non-finite number")


def encode_broker_request_frame(request: BrokerJobRequest) -> bytes:
    """Encode a strict request as a four-byte big-endian length-prefixed frame."""
    body = request.model_dump_json().encode("utf-8")
    if not body or len(body) > MAX_BROKER_FRAME_BYTES:
        raise BrokerIPCProtocolError("broker IPC request exceeds frame size limit")
    return len(body).to_bytes(_FRAME_HEADER_BYTES, "big") + body


def decode_broker_request_frame(frame: bytes) -> BrokerJobRequest:
    """Decode exactly one bounded frame and validate the strict typed request."""
    if len(frame) < _FRAME_HEADER_BYTES:
        raise BrokerIPCProtocolError("broker IPC frame header is truncated")
    declared_length = int.from_bytes(frame[:_FRAME_HEADER_BYTES], "big")
    if declared_length < 1 or declared_length > MAX_BROKER_FRAME_BYTES:
        raise BrokerIPCProtocolError("broker IPC frame length is invalid")
    if len(frame) != _FRAME_HEADER_BYTES + declared_length:
        raise BrokerIPCProtocolError("broker IPC frame length does not match payload")

    try:
        payload = frame[_FRAME_HEADER_BYTES:].decode("utf-8", errors="strict")
        parsed = json.loads(
            payload,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite,
        )
    except UnicodeDecodeError as exc:
        raise BrokerIPCProtocolError("broker IPC payload is not valid UTF-8") from exc
    except json.JSONDecodeError as exc:
        raise BrokerIPCProtocolError("broker IPC payload is not valid JSON") from exc
    except RecursionError as exc:
        raise BrokerIPCProtocolError("broker IPC payload nesting exceeds parser limits") from exc

    if not isinstance(parsed, dict):
        raise BrokerIPCProtocolError("broker IPC payload must be a JSON object")
    try:
        return BrokerJobRequest.model_validate(parsed)
    except (ValidationError, RecursionError) as exc:
        raise BrokerIPCProtocolError("broker IPC request schema is invalid") from exc
