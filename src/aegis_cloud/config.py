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


@lru_cache
def get_settings() -> Settings:
    """Return cached, validated settings."""
    return Settings()
