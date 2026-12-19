"""Validated application configuration."""

from functools import lru_cache
from typing import Literal

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import make_url


class Settings(BaseSettings):
    """Runtime settings; production configuration is deliberately strict."""

    model_config = SettingsConfigDict(
        env_prefix="AEGIS_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    environment: Literal["development", "test", "production"] = "development"
    database_url: str = "sqlite:///./aegis-local.db"
    service_name: str = "aegis-cloud-api"
    redis_url: str | None = None
    agent_ingest_per_minute: int = 120
    agent_ingest_per_day: int = 10000
    tenant_ingest_per_minute: int = 1000
    tenant_ingest_per_day: int = 50000
    api_ip_per_minute: int = 600
    attestation_challenge_per_minute: int = 5
    attestation_challenge_per_day: int = 30
    event_max_age_seconds: int = 86400
    event_max_future_skew_seconds: int = 300

    @field_validator("database_url")
    @classmethod
    def validate_production_database(cls, value: str, info):
        if info.data.get("environment") == "production":
            if not value.startswith("postgresql+psycopg://"):
                raise ValueError("production requires a PostgreSQL database URL")
            database_url = make_url(value)
            sslmode = database_url.query.get("sslmode")
            if sslmode not in {"require", "verify-ca", "verify-full"}:
                raise ValueError(
                    "production PostgreSQL connections require sslmode=require, "
                    "verify-ca, or verify-full"
                )
        return value

    @field_validator("redis_url")
    @classmethod
    def validate_production_redis(cls, value: str | None, info):
        if info.data.get("environment") == "production":
            if not value:
                raise ValueError("production requires AEGIS_REDIS_URL for shared quotas")
            if make_url(value).drivername != "rediss":
                raise ValueError("production Redis connections require TLS via a rediss:// URL")
        return value

    @field_validator(
        "agent_ingest_per_minute",
        "agent_ingest_per_day",
        "tenant_ingest_per_minute",
        "tenant_ingest_per_day",
        "api_ip_per_minute",
        "attestation_challenge_per_minute",
        "attestation_challenge_per_day",
        "event_max_age_seconds",
        "event_max_future_skew_seconds",
    )
    @classmethod
    def validate_positive_quotas(cls, value: int):
        if value < 1:
            raise ValueError("quota limits must be positive")
        return value


@lru_cache
def get_settings() -> Settings:
    """Return cached, validated settings."""
    return Settings()
