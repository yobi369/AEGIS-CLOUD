"""Versioned, bounded telemetry request and response schemas."""

import json
from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

MAX_EVENT_PAYLOAD_BYTES = 262_144


class TelemetryEventCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: UUID
    schema_version: Literal[1]
    event_type: str = Field(
        min_length=1,
        max_length=100,
        pattern=r"^[a-zA-Z0-9._:-]+$",
    )
    occurred_at: datetime
    payload: dict[str, Any]

    @field_validator("occurred_at")
    @classmethod
    def require_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("occurred_at must include a timezone")
        return value

    @field_validator("payload")
    @classmethod
    def require_json_object_within_limit(
        cls, value: dict[str, Any]
    ) -> dict[str, Any]:
        try:
            encoded = json.dumps(
                value,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise ValueError("payload must contain JSON-compatible values") from exc
        if len(encoded) > MAX_EVENT_PAYLOAD_BYTES:
            raise ValueError(
                f"payload exceeds the {MAX_EVENT_PAYLOAD_BYTES}-byte limit"
            )
        return value


class TelemetryEventAccepted(BaseModel):
    accepted: Literal[True] = True
    event_id: UUID


class AgentRevoked(BaseModel):
    """Confirmation that an agent credential has been revoked."""

    revoked: Literal[True] = True
    agent_id: UUID
