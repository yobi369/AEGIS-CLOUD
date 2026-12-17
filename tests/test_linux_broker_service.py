"""Tests for the bounded Linux broker service lifecycle."""

import os
import socket
import time
from pathlib import Path
from threading import Event, Lock, Thread

import pytest

from aegis_cloud.broker_service_lock import BrokerServiceLockLost
from aegis_cloud.linux_broker_service import (
    LinuxBrokerServiceConfig,
    run_linux_broker_service,
)


def test_service_config_rejects_unbounded_or_invalid_limits(tmp_path):
    with pytest.raises(ValueError, match="worker limit"):
        LinuxBrokerServiceConfig(
            socket_path=tmp_path / "broker.sock",
            expected_uid=os.getuid(),
            max_workers=0,
        )
    with pytest.raises(ValueError, match="timeout"):
        LinuxBrokerServiceConfig(
            socket_path=tmp_path / "broker.sock",
            expected_uid=os.getuid(),
            client_timeout_seconds=0,
        )
    with pytest.raises(ValueError, match="absolute"):
        LinuxBrokerServiceConfig(
            socket_path=Path("relative.sock"),
            expected_uid=os.getuid(),
        )


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="Unix-domain sockets unavailable")
def test_service_bounds_concurrency_and_drains_accepted_clients(monkeypatch, tmp_path):
    import aegis_cloud.linux_broker_service as service_module

    socket_path = tmp_path / "broker.sock"
    config = LinuxBrokerServiceConfig(
        socket_path=socket_path,
        expected_uid=os.getuid(),
        allowed_gids=(os.getgid(),),
        max_workers=2,
        accept_poll_seconds=0.05,
        client_timeout_seconds=1,
    )
    stop_event = Event()
    release_workers = Event()
    state_lock = Lock()
    active = 0
    maximum_active = 0
    calls = 0

    def fake_handler(connection, **_kwargs):
        nonlocal active, maximum_active, calls
        with state_lock:
            active += 1
            calls += 1
            maximum_active = max(maximum_active, active)
        try:
            assert release_workers.wait(timeout=3)
            return True
        finally:
            with state_lock:
                active -= 1

    monkeypatch.setattr(
        service_module, "handle_linux_broker_connection", fake_handler
    )
    results = []
    failures = []
    liveness_checks = []

    def run():
        try:
            results.append(
                run_linux_broker_service(
                    config=config,
                    stop_event=stop_event,
                    session_factory=lambda: pytest.fail("mock handler must not open a DB session"),
                    admission_dependencies=lambda _session: {},
                    liveness_check=lambda: liveness_checks.append(True),
                )
            )
        except Exception as exc:  # surfaced in the test thread
            failures.append(exc)

    worker = Thread(target=run, daemon=True)
    worker.start()
    deadline = time.monotonic() + 3
    clients = []
    try:
        first_client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        while True:
            if not worker.is_alive():
                raise AssertionError("service exited before becoming ready")
            try:
                first_client.connect(str(socket_path))
                clients.append(first_client)
                break
            except (ConnectionRefusedError, FileNotFoundError):
                if time.monotonic() >= deadline:
                    raise AssertionError("service did not begin listening") from None
                time.sleep(0.01)

        for _ in range(4):
            client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            client.connect(str(socket_path))
            clients.append(client)

        deadline = time.monotonic() + 3
        while calls < 2 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert calls == 2
        assert maximum_active == 2

        # With both slots occupied, further clients remain in the kernel backlog.
        stop_event.set()
        # Let the accept loop observe shutdown while both worker slots are occupied.
        time.sleep(0.1)
        release_workers.set()
        worker.join(timeout=3)
        assert not worker.is_alive(), "service failed to drain accepted clients"
        assert not failures
        assert len(results) == 1
        assert results[0].accepted_connections == 2
        assert results[0].admitted_requests == 2
        assert results[0].rejected_connections == 0
        assert maximum_active <= config.max_workers
        assert liveness_checks
    finally:
        stop_event.set()
        release_workers.set()
        for client in clients:
            client.close()
        worker.join(timeout=3)

    assert not socket_path.exists(), "service left its socket path behind"


def test_service_refuses_preexisting_socket_path(tmp_path):
    socket_path = tmp_path / "broker.sock"
    socket_path.write_text("do not replace", encoding="utf-8")
    stop_event = Event()
    with pytest.raises(ValueError, match="already exists"):
        run_linux_broker_service(
            config=LinuxBrokerServiceConfig(
                socket_path=socket_path,
                expected_uid=os.getuid(),
            ),
            stop_event=stop_event,
            session_factory=lambda: pytest.fail("must not open database"),
            admission_dependencies=lambda _session: {},
        )
    assert socket_path.read_text(encoding="utf-8") == "do not replace"


def test_service_stops_and_removes_socket_when_singleton_lock_is_lost(tmp_path):
    socket_path = tmp_path / "broker.sock"

    def lost_lock():
        raise BrokerServiceLockLost("test lock loss")

    with pytest.raises(BrokerServiceLockLost, match="test lock loss"):
        run_linux_broker_service(
            config=LinuxBrokerServiceConfig(
                socket_path=socket_path,
                expected_uid=os.getuid(),
            ),
            stop_event=Event(),
            session_factory=lambda: pytest.fail("must not open database"),
            admission_dependencies=lambda _session: {},
            liveness_check=lost_lock,
        )

    assert not socket_path.exists()
