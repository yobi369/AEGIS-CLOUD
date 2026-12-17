"""Bounded, gracefully stoppable Linux broker IPC service lifecycle.

This process accepts and durably admits requests only. It never dispatches
jobs, launches a VMM, changes host state, or performs privileged operations.
"""
from __future__ import annotations

import logging
import os
import signal
import socket
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from threading import BoundedSemaphore, Event, Lock
from typing import Any

from sqlalchemy.orm import Session, sessionmaker

from aegis_cloud.broker_admission import SqlApprovedProposalVerifier
from aegis_cloud.linux_broker_ipc_server import (
    DEFAULT_CLIENT_TIMEOUT_SECONDS,
    DEFAULT_LISTEN_BACKLOG,
    handle_linux_broker_connection,
    open_linux_broker_listener,
)
from aegis_cloud.sql_broker_authorization import SqlEd25519AuthorizationVerifier
from aegis_cloud.sql_broker_replay_store import SqlBrokerReplayStore

LOGGER = logging.getLogger("aegis_cloud.broker_service")
SessionFactory = Callable[[], Session]
AdmissionDependencies = Callable[[Session], Mapping[str, Any]]


@dataclass(frozen=True, slots=True)
class LinuxBrokerServiceConfig:
    """Validated resource and peer policy for the non-privileged broker service."""

    socket_path: Path
    expected_uid: int
    expected_audience: str = "aegis-host-broker"
    allowed_gids: tuple[int, ...] | None = None
    max_workers: int = 4
    backlog: int = DEFAULT_LISTEN_BACKLOG
    accept_poll_seconds: float = 0.5
    client_timeout_seconds: float = DEFAULT_CLIENT_TIMEOUT_SECONDS

    def __post_init__(self) -> None:
        if not self.socket_path.is_absolute():
            raise ValueError("broker socket path must be absolute")
        if type(self.expected_uid) is not int or self.expected_uid < 0:
            raise ValueError("expected broker peer UID is invalid")
        if not self.expected_audience or len(self.expected_audience) > 120:
            raise ValueError("broker audience is invalid")
        if self.allowed_gids is not None and any(
            type(gid) is not int or gid < 0 for gid in self.allowed_gids
        ):
            raise ValueError("allowed broker peer GIDs are invalid")
        if type(self.max_workers) is not int or not 1 <= self.max_workers <= 32:
            raise ValueError("broker worker limit must be between 1 and 32")
        if type(self.backlog) is not int or not 1 <= self.backlog <= 128:
            raise ValueError("broker listen backlog must be between 1 and 128")
        if (
            isinstance(self.accept_poll_seconds, bool)
            or not isinstance(self.accept_poll_seconds, (int, float))
            or not 0.05 <= self.accept_poll_seconds <= 5
        ):
            raise ValueError("broker accept poll interval must be between 0.05 and 5 seconds")
        if (
            isinstance(self.client_timeout_seconds, bool)
            or not isinstance(self.client_timeout_seconds, (int, float))
            or not 0.1 <= self.client_timeout_seconds <= 60
        ):
            raise ValueError("broker client timeout must be between 0.1 and 60 seconds")


@dataclass(frozen=True, slots=True)
class LinuxBrokerServiceResult:
    """Counts from one service lifetime; not a durable operational audit record."""

    accepted_connections: int
    admitted_requests: int
    rejected_connections: int


def run_linux_broker_service(
    *,
    config: LinuxBrokerServiceConfig,
    stop_event: Event,
    session_factory: SessionFactory,
    admission_dependencies: AdmissionDependencies,
    liveness_check: Callable[[], None] | None = None,
) -> LinuxBrokerServiceResult:
    """Run bounded concurrent IPC admission until stop_event is set.

    A semaphore is acquired before accept, so the executor never accumulates an
    unbounded work queue. Each accepted connection receives a fresh SQLAlchemy
    session from the injected factory. Shutdown stops accepting new work and
    drains already accepted handlers; each handler is bounded by its client
    timeout. The caller owns signal handling and database-engine lifecycle.
    """
    if not hasattr(stop_event, "is_set") or not hasattr(stop_event, "wait"):
        raise ValueError("stop_event must provide is_set() and wait()")

    slots = BoundedSemaphore(config.max_workers)
    counts = {"accepted": 0, "admitted": 0, "rejected": 0}
    counts_lock = Lock()

    def process(connection: socket.socket) -> None:
        admitted = False
        try:
            with connection:
                admitted = handle_linux_broker_connection(
                    connection,
                    expected_uid=config.expected_uid,
                    allowed_gids=config.allowed_gids,
                    session_factory=session_factory,
                    admission_dependencies=admission_dependencies,
                    expected_audience=config.expected_audience,
                    client_timeout_seconds=config.client_timeout_seconds,
                )
        except Exception:
            LOGGER.exception("Broker IPC connection handler failed")
        finally:
            with counts_lock:
                counts["admitted" if admitted else "rejected"] += 1
            slots.release()

    with ThreadPoolExecutor(
        max_workers=config.max_workers, thread_name_prefix="aegis-broker"
    ) as workers:
        with open_linux_broker_listener(
            config.socket_path, backlog=config.backlog
        ) as listener:
            listener.settimeout(config.accept_poll_seconds)
            LOGGER.info(
                "Broker IPC admission service listening on %s with %d workers",
                config.socket_path,
                config.max_workers,
            )
            try:
                while not stop_event.is_set():
                    if liveness_check is not None:
                        liveness_check()
                    if not slots.acquire(timeout=config.accept_poll_seconds):
                        continue
                    try:
                        connection, _ = listener.accept()
                    except TimeoutError:
                        slots.release()
                        continue
                    except OSError:
                        slots.release()
                        if stop_event.is_set():
                            break
                        raise

                    with counts_lock:
                        counts["accepted"] += 1
                    try:
                        workers.submit(process, connection)
                    except Exception:
                        connection.close()
                        slots.release()
                        raise
            finally:
                LOGGER.info("Broker IPC service stopping; draining accepted connections")

    return LinuxBrokerServiceResult(
        accepted_connections=counts["accepted"],
        admitted_requests=counts["admitted"],
        rejected_connections=counts["rejected"],
    )


def _required_environment_integer(name: str) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        raise RuntimeError(f"{name} must be configured")
    try:
        value = int(raw, 10)
    except ValueError as exc:
        raise RuntimeError(f"{name} must be an integer") from exc
    if value < 0:
        raise RuntimeError(f"{name} must not be negative")
    return value


def _load_service_config() -> LinuxBrokerServiceConfig:
    socket_path = os.environ.get("AEGIS_BROKER_SOCKET_PATH", "").strip()
    if not socket_path:
        raise RuntimeError("AEGIS_BROKER_SOCKET_PATH must be configured")
    raw_gids = os.environ.get("AEGIS_BROKER_ALLOWED_GIDS")
    allowed_gids: tuple[int, ...] | None = None
    if raw_gids is not None and raw_gids.strip():
        try:
            allowed_gids = tuple(int(part.strip(), 10) for part in raw_gids.split(","))
        except ValueError as exc:
            raise RuntimeError(
                "AEGIS_BROKER_ALLOWED_GIDS must be comma-separated integers"
            ) from exc

    try:
        return LinuxBrokerServiceConfig(
            socket_path=Path(socket_path),
            expected_uid=_required_environment_integer("AEGIS_BROKER_EXPECTED_UID"),
            expected_audience=os.environ.get(
                "AEGIS_BROKER_EXPECTED_AUDIENCE", "aegis-host-broker"
            ),
            allowed_gids=allowed_gids,
            max_workers=int(os.environ.get("AEGIS_BROKER_MAX_WORKERS", "4"), 10),
            backlog=int(os.environ.get("AEGIS_BROKER_BACKLOG", str(DEFAULT_LISTEN_BACKLOG)), 10),
            accept_poll_seconds=float(os.environ.get("AEGIS_BROKER_ACCEPT_POLL_SECONDS", "0.5")),
            client_timeout_seconds=float(
                os.environ.get(
                    "AEGIS_BROKER_CLIENT_TIMEOUT_SECONDS",
                    str(DEFAULT_CLIENT_TIMEOUT_SECONDS),
                )
            ),
        )
    except ValueError as exc:
        raise RuntimeError("broker service configuration is invalid") from exc


def main() -> None:
    """Console entry point for the unprivileged admission-only broker process."""
    import sys

    from aegis_cloud.config import get_settings
    from aegis_cloud.db import build_engine

    if not sys.platform.startswith("linux"):
        raise SystemExit("aegis-broker requires Linux")
    config = _load_service_config()
    settings = get_settings()
    engine = build_engine(settings.database_url)
    factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    policy_version = os.environ.get("AEGIS_BROKER_POLICY_VERSION", "policy-v1")
    if not policy_version or len(policy_version) > 80:
        engine.dispose()
        raise SystemExit("AEGIS_BROKER_POLICY_VERSION is invalid")

    def admission_dependencies(session: Session) -> Mapping[str, Any]:
        return {
            "signature_verifier": SqlEd25519AuthorizationVerifier(session),
            "replay_store": SqlBrokerReplayStore(session),
            "proposal_verifier": SqlApprovedProposalVerifier(
                session, current_policy_version=policy_version
            ),
        }

    stop_event = Event()

    def request_stop(signum: int, _frame: object) -> None:
        LOGGER.info("Received signal %s; graceful shutdown requested", signum)
        stop_event.set()

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)
    logging.basicConfig(
        level=os.environ.get("AEGIS_BROKER_LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    try:
        from aegis_cloud.broker_service_lock import acquire_broker_service_lock
        from aegis_cloud.broker_startup_recovery_gate import (
            require_broker_startup_ready,
        )

        with acquire_broker_service_lock(engine) as verify_singleton_lock:
            with factory() as startup_session:
                recovery_report = require_broker_startup_ready(startup_session)
            LOGGER.info(
                "Broker startup recovery gate clear: checked=%d",
                recovery_report.jobs_checked,
            )
            result = run_linux_broker_service(
                config=config,
                stop_event=stop_event,
                session_factory=factory,
                admission_dependencies=admission_dependencies,
                liveness_check=verify_singleton_lock,
            )
        LOGGER.info(
            "Broker service stopped: accepted=%d admitted=%d rejected=%d",
            result.accepted_connections,
            result.admitted_requests,
            result.rejected_connections,
        )
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
