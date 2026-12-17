"""Linux Unix-domain socket adapter for the fail-closed host broker.

The adapter authenticates the kernel-reported peer before reading request bytes,
bounds all reads, and commits admission before acknowledging the reservation.
It deliberately does not dispatch jobs or execute host actions.
"""

from __future__ import annotations

import json
import os
import socket
import stat
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from aegis_cloud.broker_admission import admit_broker_request
from aegis_cloud.broker_ipc_protocol import (
    MAX_BROKER_FRAME_BYTES,
    BrokerIPCProtocolError,
    decode_broker_request_frame,
    validate_broker_peer,
)
from aegis_cloud.linux_broker_peer_credentials import (
    read_linux_unix_peer_credentials,
)

MAX_BROKER_RESPONSE_BYTES = 4_096
DEFAULT_CLIENT_TIMEOUT_SECONDS = 5.0
DEFAULT_LISTEN_BACKLOG = 16

SessionFactory = Callable[[], Session]
AdmissionDependencies = Callable[[Session], Mapping[str, Any]]


def _recv_exact(connection: socket.socket, size: int) -> bytes:
    """Read exactly size bytes or reject a truncated/closed stream."""
    if type(size) is not int or size < 0:
        raise BrokerIPCProtocolError("broker IPC read size is invalid")
    chunks = bytearray()
    while len(chunks) < size:
        chunk = connection.recv(size - len(chunks))
        if not chunk:
            raise BrokerIPCProtocolError("broker IPC connection closed mid-frame")
        chunks.extend(chunk)
    return bytes(chunks)


def _read_request_frame(connection: socket.socket) -> bytes:
    header = _recv_exact(connection, 4)
    declared_length = int.from_bytes(header, "big")
    if declared_length < 1 or declared_length > MAX_BROKER_FRAME_BYTES:
        raise BrokerIPCProtocolError("broker IPC frame length is invalid")
    return header + _recv_exact(connection, declared_length)


def _send_response(connection: socket.socket, payload: Mapping[str, Any]) -> None:
    body = json.dumps(
        dict(payload), separators=(",", ":"), sort_keys=True
    ).encode("utf-8")
    if not body or len(body) > MAX_BROKER_RESPONSE_BYTES:
        raise BrokerIPCProtocolError("broker IPC response exceeds frame size limit")
    connection.sendall(len(body).to_bytes(4, "big") + body)


def handle_linux_broker_connection(
    connection: socket.socket,
    *,
    expected_uid: int,
    allowed_gids: Iterable[int] | None,
    session_factory: SessionFactory,
    admission_dependencies: AdmissionDependencies,
    expected_audience: str,
    client_timeout_seconds: float = DEFAULT_CLIENT_TIMEOUT_SECONDS,
) -> bool:
    """Authenticate and durably reserve one request; never dispatch it.

    Returns True only after the database commit succeeds and an acceptance
    response is sent. Unauthenticated peers receive no response. Authenticated
    peers receive a deliberately generic rejection on malformed or inadmissible
    requests so internal validation details are not disclosed over IPC.
    """
    if connection.family != socket.AF_UNIX:
        raise BrokerIPCProtocolError("broker IPC connection must be a Unix socket")
    if (
        isinstance(client_timeout_seconds, bool)
        or not isinstance(client_timeout_seconds, (int, float))
        or client_timeout_seconds <= 0
        or client_timeout_seconds > 60
    ):
        raise BrokerIPCProtocolError("broker IPC client timeout is invalid")

    connection.settimeout(float(client_timeout_seconds))
    try:
        credentials = read_linux_unix_peer_credentials(connection)
        validate_broker_peer(
            credentials, expected_uid=expected_uid, allowed_gids=allowed_gids
        )
    except Exception:
        # An unauthenticated local process receives no protocol response.
        return False

    session: Session | None = None
    try:
        request = decode_broker_request_frame(_read_request_frame(connection))
        session = session_factory()
        dependencies = dict(admission_dependencies(session))
        reservation = admit_broker_request(
            request,
            session=session,
            expected_audience=expected_audience,
            **dependencies,
        )

        # This commit is the safety boundary: no success is acknowledged until
        # the nonce and durable job reservation are committed together.
        session.commit()
    except Exception:
        if session is not None:
            try:
                session.rollback()
            except Exception:
                pass
        try:
            _send_response(
                connection,
                {"status": "rejected", "code": "request_not_admitted"},
            )
        except (OSError, BrokerIPCProtocolError, TimeoutError):
            pass
        return False
    else:
        try:
            _send_response(
                connection,
                {
                    "status": "accepted",
                    "request_id": str(request.envelope.request_id),
                    "job_id": str(reservation.job_id),
                    "disposition": reservation.disposition.value,
                    "state": reservation.state.value,
                    "revision": reservation.revision,
                },
            )
            return True
        except (OSError, BrokerIPCProtocolError, TimeoutError):
            # The reservation is already committed. Do not send a second frame
            # or imply rollback; the client must reconcile the durable job.
            return False
    finally:
        if session is not None:
            try:
                session.close()
            except Exception:
                pass


@contextmanager
def open_linux_broker_listener(
    socket_path: str | os.PathLike[str],
    *,
    backlog: int = DEFAULT_LISTEN_BACKLOG,
) -> Iterator[socket.socket]:
    """Bind a restricted Unix socket without deleting pre-existing paths.

    The parent directory must already exist, be owned by root or the effective
    service UID, and not be group/world writable. Existing paths are rejected;
    stale-socket cleanup is an explicit operator action, not an automatic one.
    """
    if not sys_platform_is_linux():
        raise BrokerIPCProtocolError("the host broker listener requires Linux")
    if type(backlog) is not int or not 1 <= backlog <= 128:
        raise BrokerIPCProtocolError("broker IPC listen backlog is invalid")

    path = Path(socket_path)
    if not path.is_absolute():
        raise BrokerIPCProtocolError("broker IPC socket path must be absolute")
    encoded_path = os.fsencode(path)
    if len(encoded_path) > 107:
        raise BrokerIPCProtocolError("broker IPC socket path is too long")

    parent_info = os.stat(path.parent, follow_symlinks=False)
    if not stat.S_ISDIR(parent_info.st_mode):
        raise BrokerIPCProtocolError("broker IPC socket parent is not a directory")
    if parent_info.st_uid not in {0, os.geteuid()}:
        raise BrokerIPCProtocolError("broker IPC socket parent has an untrusted owner")
    if stat.S_IMODE(parent_info.st_mode) & 0o022:
        raise BrokerIPCProtocolError("broker IPC socket parent is group/world writable")
    if os.path.lexists(path):
        raise BrokerIPCProtocolError("broker IPC socket path already exists")

    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    bound = False
    identity: tuple[int, int] | None = None
    try:
        listener.bind(os.fspath(path))
        bound = True
        path_info = os.stat(path, follow_symlinks=False)
        if not stat.S_ISSOCK(path_info.st_mode):
            raise BrokerIPCProtocolError("broker IPC path is not a socket")
        identity = (path_info.st_dev, path_info.st_ino)
        os.chmod(path, 0o660)
        secured_info = os.stat(path, follow_symlinks=False)
        if (
            not stat.S_ISSOCK(secured_info.st_mode)
            or (secured_info.st_dev, secured_info.st_ino) != identity
        ):
            raise BrokerIPCProtocolError("broker IPC socket path changed during setup")
        listener.listen(backlog)
        yield listener
    finally:
        listener.close()
        if bound and identity is not None:
            try:
                current = os.stat(path, follow_symlinks=False)
                if (
                    stat.S_ISSOCK(current.st_mode)
                    and (current.st_dev, current.st_ino) == identity
                ):
                    os.unlink(path)
            except FileNotFoundError:
                pass


def serve_linux_broker_once(
    listener: socket.socket,
    *,
    expected_uid: int,
    allowed_gids: Iterable[int] | None,
    session_factory: SessionFactory,
    admission_dependencies: AdmissionDependencies,
    expected_audience: str,
    client_timeout_seconds: float = DEFAULT_CLIENT_TIMEOUT_SECONDS,
) -> bool:
    """Accept and process one connection; safe to call from a service loop."""
    is_stream_socket = listener.type & socket.SOCK_STREAM == socket.SOCK_STREAM
    if listener.family != socket.AF_UNIX or not is_stream_socket:
        raise BrokerIPCProtocolError("broker IPC listener must be a Unix stream socket")
    connection, _ = listener.accept()
    with connection:
        return handle_linux_broker_connection(
            connection,
            expected_uid=expected_uid,
            allowed_gids=allowed_gids,
            session_factory=session_factory,
            admission_dependencies=admission_dependencies,
            expected_audience=expected_audience,
            client_timeout_seconds=client_timeout_seconds,
        )


def sys_platform_is_linux() -> bool:
    """Keep platform detection isolated for deterministic platform tests."""
    import sys

    return sys.platform.startswith("linux")
