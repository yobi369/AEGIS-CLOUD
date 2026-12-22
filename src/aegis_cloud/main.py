"""HTTP application entry point."""
from fastapi import FastAPI, HTTPException, status
from sqlalchemy import text

from aegis_cloud import __version__
from aegis_cloud.attestation_routes import router as attestation_router
from aegis_cloud.config import Settings, get_settings
from aegis_cloud.db import build_engine
from aegis_cloud.execution_gate import router as execution_gate_router
from aegis_cloud.middleware import RequestBodyLimitMiddleware
from aegis_cloud.rate_limits import (
    AgentQuotaLimiter,
    GlobalIPRateLimiter,
    GlobalIPRateLimitMiddleware,
)
from aegis_cloud.response_proposals import router as response_proposals_router
from aegis_cloud.routes import router


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create the API application with explicit, testable configuration."""
    runtime = settings or get_settings()
    application = FastAPI(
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
    application.add_middleware(RequestBodyLimitMiddleware)
    application.state.engine = build_engine(runtime.database_url)
    application.state.agent_quota_limiter = AgentQuotaLimiter(
        runtime.redis_url,
        per_minute=runtime.agent_ingest_per_minute,
        per_day=runtime.agent_ingest_per_day,
        tenant_per_minute=runtime.tenant_ingest_per_minute,
        tenant_per_day=runtime.tenant_ingest_per_day,
        attestation_per_minute=runtime.attestation_challenge_per_minute,
        attestation_per_day=runtime.attestation_challenge_per_day,
    )
    application.state.api_ip_rate_limiter = GlobalIPRateLimiter(
        runtime.redis_url, per_minute=runtime.api_ip_per_minute
    )
    application.add_middleware(
        GlobalIPRateLimitMiddleware, limiter=application.state.api_ip_rate_limiter
    )
    application.include_router(router)
    application.include_router(attestation_router)
    application.include_router(response_proposals_router)
    application.include_router(execution_gate_router)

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
        return response

    @application.get("/health", tags=["operations"])
    def health() -> dict[str, str]:
        """Liveness only; does not disclose configuration or dependency details."""
        return {"status": "ok", "service": runtime.service_name, "version": __version__}

    @application.get("/ready", tags=["operations"])
    def readiness() -> dict[str, str]:
        """Report ready only when persistence and shared abuse protection are reachable."""
        try:
            with application.state.engine.connect() as connection:
                connection.execute(text("SELECT 1"))
            if runtime.environment == "production":
                application.state.agent_quota_limiter.ping()
                application.state.api_ip_rate_limiter.ping()
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Persistence or abuse-protection dependency unavailable",
            ) from exc
        return {"status": "ready"}

    return application


app = create_app()
