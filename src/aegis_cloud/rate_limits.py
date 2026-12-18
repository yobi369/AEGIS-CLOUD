"""Shared Redis-backed agent ingestion quotas with a local development fallback."""
from __future__ import annotations

import threading
import time
from uuid import UUID

from fastapi import Depends, HTTPException, Request, status

from aegis_cloud.security import AuthenticatedAgent, authenticate_agent

try:
    from redis import Redis
except ImportError:  # pragma: no cover
    Redis = None

_QUOTA_SCRIPT = """
local now = redis.call('TIME')
local epoch = tonumber(now[1])
local allowed = 1
local retry = 1
for i = 1, #KEYS do
    local limit = tonumber(ARGV[(i - 1) * 2 + 1])
    local window = tonumber(ARGV[(i - 1) * 2 + 2])
    local bucket = math.floor(epoch / window)
    local key = KEYS[i] .. ':' .. tostring(bucket)
    local count = redis.call('INCR', key)
    if count == 1 then redis.call('EXPIRE', key, window + 1) end
    if count > limit then
        allowed = 0
        local remaining = window - (epoch % window)
        if remaining > retry then retry = remaining end
    end
end
return {allowed, retry}
"""


class AgentQuotaLimiter:
    """Apply fixed-window quotas atomically across all API instances."""

    def __init__(self, redis_url: str | None, *, per_minute: int = 120,
                 per_day: int = 10000, redis_client=None):
        if per_minute < 1 or per_day < 1:
            raise ValueError("quota limits must be positive")
        self.per_minute = per_minute
        self.per_day = per_day
        self._lock = threading.Lock()
        self._local: dict[tuple[UUID, int], tuple[int, int]] = {}
        self._redis = redis_client
        if self._redis is None and redis_url:
            if Redis is None:
                raise RuntimeError("redis package is required when AEGIS_REDIS_URL is set")
            self._redis = Redis.from_url(
                redis_url, socket_connect_timeout=2, socket_timeout=2
            )

    def ping(self) -> bool:
        """Verify the shared limiter backend when one is configured."""
        return True if self._redis is None else bool(self._redis.ping())

    def check(self, agent_id: UUID) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds); Redis errors propagate to fail closed."""
        if self._redis is not None:
            result = self._redis.eval(
                _QUOTA_SCRIPT, 2,
                f"aegis:quota:agent:{{{agent_id}}}:minute",
                f"aegis:quota:agent:{{{agent_id}}}:day",
                str(self.per_minute), "60", str(self.per_day), "86400",
            )
            return bool(int(result[0])), max(1, int(result[1]))

        now = time.time()
        allowed, retry_after = True, 1
        with self._lock:
            updates = []
            for window, limit in ((60, self.per_minute), (86400, self.per_day)):
                bucket = int(now // window)
                key = (agent_id, window)
                count, previous_bucket = self._local.get(key, (0, bucket))
                count = count + 1 if previous_bucket == bucket else 1
                updates.append((key, count, bucket))
                if count > limit:
                    allowed = False
                    retry_after = max(retry_after, int(window - (now % window)) or 1)
            for key, count, bucket in updates:
                self._local[key] = (count, bucket)
        return allowed, retry_after


def enforce_agent_quota(
    request: Request,
    agent: AuthenticatedAgent = Depends(authenticate_agent),  # noqa: B008
) -> AuthenticatedAgent:
    """Authenticate first, then charge the request to its verified agent identity."""
    try:
        allowed, retry_after = request.app.state.agent_quota_limiter.check(agent.agent_id)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Ingestion protection temporarily unavailable",
            headers={"Retry-After": "5"},
        ) from exc
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Agent ingestion quota exceeded",
            headers={"Retry-After": str(retry_after)},
        )
    return agent
