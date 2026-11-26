from alembic.config import Config
from alembic.script import ScriptDirectory
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.pool import StaticPool

import aegis_cloud.main as main_module
from aegis_cloud.config import Settings
from aegis_cloud.main import create_app


def client_for(environment: str = "test") -> TestClient:
    settings = Settings(environment=environment)
    return TestClient(create_app(settings))


def test_health_is_minimal_and_does_not_expose_configuration():
    response = client_for().get("/health")
    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "service": "aegis-cloud-api",
        "version": "0.1.0",
    }
    assert "database" not in response.text
    assert "secret" not in response.text


def test_security_headers_are_present():
    response = client_for().get("/health")
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["cache-control"] == "no-store"


def test_readiness_returns_only_status():
    response = client_for().get("/ready")
    assert response.status_code == 200
    assert response.json() == {"status": "ready"}


def test_production_rejects_sqlite_database():
    try:
        Settings(environment="production", database_url="sqlite:///./unsafe.db")
    except ValueError as exc:
        assert "production requires a PostgreSQL" in str(exc)
    else:
        raise AssertionError("production configuration accepted SQLite")

def test_production_requires_tls_for_postgresql():
    try:
        Settings(
            environment="production",
            database_url="postgresql+psycopg://aegis:secret@db.example/aegis",
        )
    except ValueError as exc:
        assert "sslmode" in str(exc)
    else:
        raise AssertionError("production configuration accepted PostgreSQL without TLS")


def test_production_accepts_tls_protected_postgresql():
    settings = Settings(
        environment="production",
        database_url=(
            "postgresql+psycopg://aegis:secret@db.example/aegis?sslmode=verify-full"
        ),
        allowed_hosts=["api.example.com"],
    )
    assert settings.environment == "production"


def test_production_disables_openapi_docs_and_sets_strict_browser_headers():
    settings = Settings(
        environment="production",
        database_url=(
            "postgresql+psycopg://aegis:secret@db.example/aegis"
            "?sslmode=verify-full"
        ),
        allowed_hosts=["api.example.com"],
    )
    client = TestClient(
        create_app(settings), base_url="https://api.example.com"
    )

    for path in ("/openapi.json", "/docs", "/redoc"):
        response = client.get(path)
        assert response.status_code == 404

    response = client.get("/health")
    assert response.status_code == 200
    assert response.headers["strict-transport-security"] == (
        "max-age=31536000; includeSubDomains"
    )
    assert response.headers["content-security-policy"] == (
        "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
    )
    assert response.headers["x-permitted-cross-domain-policies"] == "none"


def test_application_shutdown_disposes_database_engine(monkeypatch):
    disposed = []
    original_dispose = Engine.dispose

    def track_dispose(engine, *args, **kwargs):
        disposed.append(engine)
        return original_dispose(engine, *args, **kwargs)

    monkeypatch.setattr(Engine, "dispose", track_dispose)
    app = create_app(Settings(environment="test"))
    engine = app.state.engine

    with TestClient(app) as client:
        assert client.get("/health").status_code == 200

    assert engine in disposed


def test_production_requires_explicit_non_wildcard_host_allowlist():
    database_url = (
        "postgresql+psycopg://aegis:secret@db.example/aegis?sslmode=verify-full"
    )
    try:
        Settings(environment="production", database_url=database_url)
    except ValueError as exc:
        assert "AEGIS_ALLOWED_HOSTS" in str(exc)
    else:
        raise AssertionError("production configuration accepted an empty host allowlist")

    try:
        Settings(
            environment="production",
            database_url=database_url,
            allowed_hosts=["*"],
        )
    except ValueError as exc:
        assert "explicit hostnames" in str(exc)
    else:
        raise AssertionError("production configuration accepted a wildcard host")


def test_production_host_middleware_rejects_unlisted_hosts():
    settings = Settings(
        environment="production",
        database_url=(
            "postgresql+psycopg://aegis:secret@db.example/aegis"
            "?sslmode=verify-full"
        ),
        allowed_hosts=["api.example.com"],
    )
    client = TestClient(
        create_app(settings), base_url="https://api.example.com"
    )
    assert client.get("/health").status_code == 200
    rejected = client.get("/health", headers={"host": "attacker.example"})
    assert rejected.status_code == 400



def _production_settings():
    return Settings(
        environment="production",
        database_url=(
            "postgresql+psycopg://aegis:secret@db.example/aegis"
            "?sslmode=verify-full"
        ),
        allowed_hosts=["testserver"],
    )


def _readiness_engine(migration_revision):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    with engine.begin() as connection:
        connection.execute(
            text(
                "CREATE TABLE alembic_version "
                "(version_num VARCHAR(32) NOT NULL PRIMARY KEY)"
            )
        )
        connection.execute(
            text("INSERT INTO alembic_version (version_num) VALUES (:revision)"),
            {"revision": migration_revision},
        )
    return engine


def test_production_readiness_requires_current_migration_head(monkeypatch):
    expected_head = ScriptDirectory.from_config(Config("alembic.ini")).get_heads()[0]
    engine = _readiness_engine(expected_head)
    monkeypatch.setattr(main_module, "build_engine", lambda _url: engine)

    with TestClient(
        create_app(_production_settings()), base_url="https://testserver"
    ) as client:
        response = client.get("/ready")

    assert response.status_code == 200
    assert response.json() == {"status": "ready"}


def test_production_readiness_fails_closed_on_stale_schema(monkeypatch):
    engine = _readiness_engine("0000_stale_schema")
    monkeypatch.setattr(main_module, "build_engine", lambda _url: engine)

    with TestClient(
        create_app(_production_settings()), base_url="https://testserver"
    ) as client:
        response = client.get("/ready")

    assert response.status_code == 503
    assert response.json() == {"detail": "Persistence dependency unavailable"}
