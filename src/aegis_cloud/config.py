"""Validated application configuration."""

from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator, model_validator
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
    allowed_hosts: list[str] = Field(default_factory=list)

    @field_validator("allowed_hosts")
    @classmethod
    def normalize_allowed_hosts(cls, value: list[str]) -> list[str]:
        normalized = [host.strip().lower() for host in value]
        if any(not host or host == "*" or "/" in host or "://" in host for host in normalized):
            raise ValueError("allowed_hosts must contain explicit hostnames or IP addresses")
        return list(dict.fromkeys(normalized))

    @model_validator(mode="after")
    def require_production_hosts(self):
        if self.environment == "production" and not self.allowed_hosts:
            raise ValueError("production requires an explicit AEGIS_ALLOWED_HOSTS allowlist")
        return self

    @field_validator("database_url")
    @classmethod
    def validate_production_database(cls, value: str, info):
        if info.data.get("environment") == "production":
            try:
                parsed = make_url(value)
            except Exception as exc:
                raise ValueError("production database URL is invalid") from exc
            if parsed.drivername != "postgresql+psycopg":
                raise ValueError("production requires a PostgreSQL psycopg database URL")
            sslmode = parsed.query.get("sslmode")
            if sslmode not in {"require", "verify-ca", "verify-full"}:
                raise ValueError(
                    "production database connections require sslmode=require or stronger"
                )
        return value


@lru_cache
def get_settings() -> Settings:
    """Return cached, validated settings."""
    return Settings()
