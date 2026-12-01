"""PostgreSQL session advisory lock for a single active broker admission service."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager

from sqlalchemy import Engine, text
from sqlalchemy.engine import Connection


BROKER_SERVICE_ADVISORY_LOCK_KEY = 0x4145474953434C44


class BrokerServiceAlreadyRunning(RuntimeError):
    """Another broker admission process already owns the singleton lock."""


class BrokerServiceLockLost(RuntimeError):
    """The database session that owned the broker singleton lock was lost."""


def assert_broker_service_lock(connection: Connection, backend_pid: int) -> None:
    """Fail if SQLAlchemy reconnected or the lock-owning backend changed."""
    try:
        current_pid = connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
        connection.commit()
    except Exception as exc:
        raise BrokerServiceLockLost("broker singleton lock connection is unavailable") from exc
    if current_pid != backend_pid:
        raise BrokerServiceLockLost("broker singleton lock database session changed")


@contextmanager
def acquire_broker_service_lock(engine: Engine) -> Iterator[Callable[[], None]]:
    """Hold one PostgreSQL session lock for the entire service lifetime.

    The backend PID is pinned and checked by the service accept loop. If the
    database connection drops and SQLAlchemy reconnects, the PID changes and
    the service stops instead of continuing without its singleton fence.
    """
    if engine.dialect.name != "postgresql":
        raise RuntimeError("broker service singleton lock requires PostgreSQL")

    with engine.connect() as connection:
        try:
            acquired = connection.execute(
                text("SELECT pg_try_advisory_lock(:lock_key)"),
                {"lock_key": BROKER_SERVICE_ADVISORY_LOCK_KEY},
            ).scalar_one()
            connection.commit()
        except Exception as exc:
            raise BrokerServiceLockLost("could not acquire broker singleton lock") from exc
        if not acquired:
            raise BrokerServiceAlreadyRunning(
                "another broker admission service already holds the singleton lock"
            )

        try:
            backend_pid = connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
            connection.commit()
        except Exception as exc:
            raise BrokerServiceLockLost(
                "could not identify broker singleton lock database session"
            ) from exc

        try:
            yield lambda: assert_broker_service_lock(connection, backend_pid)
        finally:
            try:
                connection.execute(
                    text("SELECT pg_advisory_unlock(:lock_key)"),
                    {"lock_key": BROKER_SERVICE_ADVISORY_LOCK_KEY},
                )
                connection.commit()
            except Exception:
                # Closing the PostgreSQL session releases any session-level lock.
                connection.invalidate()
