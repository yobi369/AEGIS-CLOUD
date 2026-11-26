from fastapi.testclient import TestClient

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
    )
    assert settings.environment == "production"
