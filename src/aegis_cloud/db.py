"""Database engine and request-scoped session management."""
from collections.abc import Generator

from fastapi import Request
from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

def build_engine(database_url: str) -> Engine:
    """Build an engine with safe local SQLite behavior for tests and development."""
    options: dict = {"pool_pre_ping": True}
    if database_url.startswith("sqlite"):
        options["connect_args"] = {"check_same_thread": False}
        if database_url in {"sqlite://", "sqlite:///:memory:"}:
            options["poolclass"] = StaticPool
    return create_engine(database_url, **options)

def get_db(request: Request) -> Generator[Session, None, None]:
    """Yield a request-scoped session from the application engine."""
    factory = sessionmaker(
        bind=request.app.state.engine,
        autoflush=False,
        expire_on_commit=False,
    )
    with factory() as session:
        yield session
