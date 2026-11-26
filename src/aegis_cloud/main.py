"""HTTP application entry point."""

from contextlib import asynccontextmanager

from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from fastapi import FastAPI, HTTPException, status
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from starlette.middleware.trustedhost import TrustedHostMiddleware

from aegis_cloud import __version__
from aegis_cloud.broker_authorization_api import router as broker_authorization_router
from aegis_cloud.config import Settings, get_settings
from aegis_cloud.db import build_engine
from aegis_cloud.execution_gate import router as execution_gate_router
from aegis_cloud.request_limits import (
    DEFAULT_MAX_REQUEST_BODY_BYTES,
    RequestBodyLimitMiddleware,
)
from aegis_cloud.response_proposals import router as response_proposals_router
from aegis_cloud.routes import router
from aegis_cloud.simulation import router as simulation_router


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create the API application with explicit, testable configuration."""
    runtime = settings or get_settings()
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        try:
            yield
        finally:
            app.state.engine.dispose()

    application = FastAPI(
        lifespan=lifespan,
        title="AEGIS CLOUD API",
        version=__version__,
        description=(
            "Cloud-agnostic cyber resilience foundation. "
            "Security findings are evidence-linked investigation leads, not proof of compromise."
        ),
        docs_url=None if runtime.environment == "production" else "/docs",
        redoc_url=None if runtime.environment == "production" else "/redoc",
        openapi_url=None if runtime.environment == "production" else "/openapi.json",
    )
    application.state.engine = build_engine(runtime.database_url)
    if runtime.environment == "production":
        migration_config = Config("alembic.ini")
        application.state.expected_migration_heads = frozenset(
            ScriptDirectory.from_config(migration_config).get_heads()
        )
    if runtime.allowed_hosts:
        application.add_middleware(
            TrustedHostMiddleware,
            allowed_hosts=runtime.allowed_hosts,
        )
    application.add_middleware(
        RequestBodyLimitMiddleware,
        max_body_bytes=DEFAULT_MAX_REQUEST_BODY_BYTES,
    )
    application.include_router(router)
    application.include_router(response_proposals_router)
    application.include_router(broker_authorization_router)
    application.include_router(execution_gate_router)
    application.include_router(simulation_router)

    @application.middleware("http")
    async def security_headers(request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Cache-Control", "no-store")
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
        )
        response.headers.setdefault("X-Permitted-Cross-Domain-Policies", "none")
        if runtime.environment == "production":
            response.headers.setdefault(
                "Strict-Transport-Security",
                "max-age=31536000; includeSubDomains",
            )
            response.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
            )
        return response

    @application.get("/health", tags=["operations"])
    def health() -> dict[str, str]:
        """Liveness only; does not disclose configuration or dependency details."""
        return {"status": "ok", "service": runtime.service_name, "version": __version__}

    @application.get("/ready", tags=["operations"])
    def readiness() -> dict[str, str]:
        """Report ready only when the configured database accepts a query."""
        try:
            with application.state.engine.connect() as connection:
                connection.execute(text("SELECT 1"))
                if runtime.environment == "production":
                    current_heads = frozenset(
                        MigrationContext.configure(connection).get_current_heads()
                    )
                    if current_heads != application.state.expected_migration_heads:
                        raise RuntimeError("database schema is not at the expected migration head")
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Persistence dependency unavailable",
            ) from exc
        return {"status": "ready"}

    return application


app = create_app()
