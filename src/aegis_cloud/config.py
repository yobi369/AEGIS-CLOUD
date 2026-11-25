"""Validated application configuration."""

from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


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
    max_event_bytes: int = Field(default=262_144, ge=1_024, le=2_097_152)

    @field_validator("database_url")
    @classmethod
    def validate_production_database(cls, value: str, info):
        if info.data.get("environment") == "production" and not value.startswith(
            ("postgresql://", "postgresql+psycopg://")
        ):
            raise ValueError("production requires a PostgreSQL database URL")
        return value


@lru_cache
def get_settings() -> Settings:
    """Return cached, validated settings."""
    return Settings()
