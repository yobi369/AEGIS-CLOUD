"""HTTP application entry point."""

from fastapi import FastAPI

from aegis_cloud import __version__
from aegis_cloud.config import Settings, get_settings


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
    )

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
        """Configuration readiness; database connectivity is added with persistence."""
        return {"status": "ready"}

    return application


app = create_app()
