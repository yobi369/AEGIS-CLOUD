"""Linux kernel peer-credential reader for already-accepted Unix sockets.

This adapter does not create, bind, listen on, or accept sockets. The caller
must supply an AF_UNIX connected socket and must validate the returned UID/GID
before parsing any broker request.
"""

import socket
import struct

from aegis_cloud.broker_ipc_protocol import (
    BrokerIPCProtocolError,
    BrokerPeerCredentials,
)


def read_linux_unix_peer_credentials(connection: socket.socket) -> BrokerPeerCredentials:
    """Read PID/UID/GID from Linux SO_PEERCRED, never from request payload data."""
    if not sys_platform_is_linux():
        raise BrokerIPCProtocolError("SO_PEERCRED is supported only on Linux")
    if connection.family != socket.AF_UNIX:
        raise BrokerIPCProtocolError("broker IPC connection must be a Unix socket")
    peer_credential_option = getattr(socket, "SO_PEERCRED", None)
    if peer_credential_option is None:
        raise BrokerIPCProtocolError("Linux SO_PEERCRED is unavailable")

    try:
        raw = connection.getsockopt(
            socket.SOL_SOCKET,
            peer_credential_option,
            struct.calcsize("3i"),
        )
        pid, uid, gid = struct.unpack("3i", raw)
    except (OSError, struct.error) as exc:
        raise BrokerIPCProtocolError("kernel peer credentials could not be read") from exc

    try:
        return BrokerPeerCredentials(uid=uid, gid=gid, pid=pid)
    except ValueError as exc:
        raise BrokerIPCProtocolError("kernel returned invalid peer credentials") from exc


def sys_platform_is_linux() -> bool:
    """Keep platform detection isolated so it can be substituted in tests."""
    import sys

    return sys.platform.startswith("linux")
