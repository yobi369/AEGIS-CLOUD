"""Tests for PostgreSQL broker service singleton fencing."""

import pytest
from sqlalchemy import create_engine, text

from aegis_cloud.broker_service_lock import (
    BrokerServiceAlreadyRunning,
    BrokerServiceLockLost,
    acquire_broker_service_lock,
    assert_broker_service_lock,
)


def test_broker_service_lock_requires_postgresql():
    engine = create_engine("sqlite://")
    try:
        with pytest.raises(RuntimeError, match="requires PostgreSQL"):
            with acquire_broker_service_lock(engine):
                pytest.fail("SQLite must never acquire the broker singleton lock")
    finally:
        engine.dispose()


def test_postgres_broker_service_lock_is_exclusive_and_released(db_session):
    engine = db_session.get_bind()
    if engine.dialect.name != "postgresql":
        pytest.skip("PostgreSQL advisory locks are required")

    with acquire_broker_service_lock(engine) as verify_lock:
        verify_lock()
        with pytest.raises(BrokerServiceAlreadyRunning, match="already holds"):
            with acquire_broker_service_lock(engine):
                pytest.fail("second broker process must not acquire singleton lock")

    with acquire_broker_service_lock(engine) as verify_lock:
        verify_lock()


def test_lock_health_check_detects_backend_change():
    class FakeResult:
        def scalar_one(self):
            return 101

    class FakeConnection:
        def __init__(self):
            self.commits = 0

        def execute(self, _statement):
            return FakeResult()

        def commit(self):
            self.commits += 1

    connection = FakeConnection()
    with pytest.raises(BrokerServiceLockLost, match="session changed"):
        assert_broker_service_lock(connection, backend_pid=100)
    assert connection.commits == 1
