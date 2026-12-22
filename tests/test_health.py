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


def test_api_documentation_and_schema_are_disabled_in_production():
    settings = Settings(
        environment="production",
        database_url="postgresql+psycopg://aegis:unused@localhost/aegis?sslmode=verify-full",
        redis_url="rediss://localhost:6380/0",
    )
    app = create_app(settings)
    assert app.docs_url is None
    assert app.redoc_url is None
    assert app.openapi_url is None


def test_production_requires_tls_for_postgresql():
    try:
        Settings(
            environment="production",
            database_url="postgresql+psycopg://aegis:unused@localhost/aegis",
            redis_url="rediss://localhost:6380/0",
        )
    except ValueError as exc:
        assert "sslmode" in str(exc)
    else:
        raise AssertionError("production configuration accepted PostgreSQL without TLS")

    secure = Settings(
        environment="production",
        database_url=(
            "postgresql+psycopg://aegis:unused@localhost/aegis?sslmode=verify-full"
        ),
        redis_url="rediss://localhost:6380/0",
    )
    assert secure.environment == "production"


def test_production_requires_shared_redis_for_quotas():
    try:
        Settings(
            environment="production",
            database_url=(
                "postgresql+psycopg://aegis:unused@localhost/aegis?sslmode=verify-full"
            ),
        )
    except ValueError as exc:
        assert "AEGIS_REDIS_URL" in str(exc)
    else:
        raise AssertionError("production configuration accepted missing Redis")


def test_production_rejects_non_tls_redis_url():
    try:
        Settings(
            environment="production",
            database_url=(
                "postgresql+psycopg://aegis:unused@localhost/aegis?sslmode=verify-full"
            ),
            redis_url="redis://localhost:6379/0",
        )
    except ValueError as exc:
        assert "rediss://" in str(exc)
    else:
        raise AssertionError("production configuration accepted Redis without TLS")


def test_tenant_and_global_rate_limit_settings_must_be_positive():
    for field in (
        "tenant_ingest_per_minute",
        "tenant_ingest_per_day",
        "api_ip_per_minute",
        "event_max_age_seconds",
        "event_max_future_skew_seconds",
    ):
        try:
            Settings(**{field: 0})
        except ValueError as exc:
            assert "positive" in str(exc)
        else:
            raise AssertionError(f"{field} accepted a non-positive value")
