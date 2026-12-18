"""Shared Redis-backed agent ingestion quotas with a local development fallback."""

from __future__ import annotations

import threading
import time
from collections import defaultdict
from uuid import UUID

from fastapi import Depends, HTTPException, Request, status

from aegis_cloud.security import AuthenticatedAgent, authenticate_agent

try:
    from redis import Redis
except ImportError:  # pragma: no cover - packaging installs redis in supported builds
    Redis = None


_QUOTA_SCRIPT = """
local now = redis.call('TIME')
local epoch = tonumber(now[1])
local allowed = 1
local retry = 0
for i, limit in ipairs(ARGV) do
    local window = tonumber(limit)
    local bucket = math.floor(epoch / window)
    local key = KEYS[i] .. ':' .. tostring(bucket)
    local count = redis.call('INCR', key)
    if count == 1 then
        redis.call('EXPIRE', key, window + 1)
    end
    if count > tonumber(ARGV[#ARGV - (#KEYS - i)]) then
        allowed = 0
        local remaining = window - (epoch % window)
        if remaining > retry then retry = remaining end
    end
end
return {allowed, retry}
"""


class AgentQuotaLimiter:
    """Apply fixed-window quotas atomically across all API instances."""

    def __init__(
        self,
        redis_url: str | None,
        *,
        per_minute: int = 120,
        per_day: int = 10000,
        redis_client=None,
    ):
        if per_minute < 1 or per_day < 1:
            raise ValueError("quota limits must be positive")
        self.per_minute = per_minute
        self.per_day = per_day
        self._lock = threading.Lock()
        self._local: dict[tuple[UUID, int], tuple[int, float]] = defaultdict(
            lambda: (0, 0.0)
        )
        self._redis = redis_client
        if self._redis is None and redis_url:
            if Redis is None:
                raise RuntimeError("redis package is required when AEGIS_REDIS_URL is set")
            self._redis = Redis.from_url(redis_url, socket_connect_timeout=2, socket_timeout=2)

    def check(self, agent_id: UUID) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds); fail closed on Redis errors."""
        if self._redis is not None:
            minute_prefix = f"aegis:quota:agent:{agent_id}:60"
            day_prefix = f"aegis:quota:agent:{agent_id}:86400"
            result = self._redis.eval(
                _QUOTA_SCRIPT,
                2,
                minute_prefix,
                day_prefix,
                str(self.per_minute),
                "60",
                str(self.per_day),
                "86400",
            )
            return bool(int(result[0])), max(1, int(result[1]))

        now = time.time()
        windows = ((60, self.per_minute), (86400, self.per_day))
        with self._lock:
            allowed = True
            retry_after = 1
            updates = []
            for window, limit in windows:
                bucket = int(now // window)
                key = (agent_id, window)
                count, current_bucket = self._local[key]
                if current_bucket != bucket:
                    count, current_bucket = 0, bucket
                count += 1
                updates.append((key, count, current_bucket))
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
    limiter: AgentQuotaLimiter = request.app.state.agent_quota_limiter
    try:
        allowed, retry_after = limiter.check(agent.agent_id)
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
