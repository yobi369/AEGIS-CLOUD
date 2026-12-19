"""Shared Redis-backed ingestion quotas and API abuse controls."""
from __future__ import annotations

import hashlib
import threading
import time
from uuid import UUID

from fastapi import Depends, HTTPException, Request, status
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

from aegis_cloud.security import AuthenticatedAgent, authenticate_agent

try:
    from redis import Redis
except ImportError:  # pragma: no cover
    Redis = None

_FIXED_WINDOW_SCRIPT = """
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


class _LocalFixedWindows:
    """Small process-local fallback for development and deterministic tests."""

    def __init__(self):
        self._lock = threading.Lock()
        self._counts: dict[tuple[str, int], tuple[int, int]] = {}

    def check(self, limits: list[tuple[str, int, int]]) -> tuple[bool, int]:
        now = time.time()
        allowed, retry_after = True, 1
        with self._lock:
            updates = []
            for identity, window, limit in limits:
                bucket = int(now // window)
                key = (identity, window)
                count, previous_bucket = self._counts.get(key, (0, bucket))
                count = count + 1 if previous_bucket == bucket else 1
                updates.append((key, count, bucket))
                if count > limit:
                    allowed = False
                    retry_after = max(retry_after, int(window - (now % window)) or 1)
            for key, count, bucket in updates:
                self._counts[key] = (count, bucket)
        return allowed, retry_after


class AgentQuotaLimiter:
    """Apply per-agent and per-tenant quotas atomically across API instances."""

    def __init__(
        self,
        redis_url: str | None,
        *,
        per_minute: int = 120,
        per_day: int = 10000,
        tenant_per_minute: int = 1000,
        tenant_per_day: int = 50000,
        attestation_per_minute: int = 5,
        attestation_per_day: int = 30,
        redis_client=None,
    ):
        if min(
            per_minute, per_day, tenant_per_minute, tenant_per_day,
            attestation_per_minute, attestation_per_day,
        ) < 1:
            raise ValueError("quota limits must be positive")
        self.per_minute = per_minute
        self.per_day = per_day
        self.tenant_per_minute = tenant_per_minute
        self.tenant_per_day = tenant_per_day
        self.attestation_per_minute = attestation_per_minute
        self.attestation_per_day = attestation_per_day
        self._local = _LocalFixedWindows()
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

    def check(
        self, agent_id: UUID, organization_id: UUID | None = None
    ) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds); backend errors fail closed upstream."""
        limits = [
            (f"agent:{agent_id}:minute", 60, self.per_minute),
            (f"agent:{agent_id}:day", 86400, self.per_day),
        ]
        if organization_id is not None:
            limits.extend(
                [
                    (f"tenant:{organization_id}:minute", 60, self.tenant_per_minute),
                    (f"tenant:{organization_id}:day", 86400, self.tenant_per_day),
                ]
            )
        if self._redis is None:
            return self._local.check(limits)

        # All keys share the tenant hash tag, so the Lua script also works on Redis Cluster.
        tag = str(organization_id or agent_id)
        keys = [
            f"aegis:quota:{{{tag}}}:{identity}:{window}"
            for identity, window, _limit in limits
        ]
        args = []
        for _identity, window, limit in limits:
            args.extend((str(limit), str(window)))
        result = self._redis.eval(_FIXED_WINDOW_SCRIPT, len(keys), *keys, *args)
        return bool(int(result[0])), max(1, int(result[1]))

    def check_attestation_challenge(self, agent_id: UUID) -> tuple[bool, int]:
        """Apply a dedicated, agent-scoped quota to challenge issuance."""
        limits = [
            (f"attestation-agent:{agent_id}:minute", 60, self.attestation_per_minute),
            (f"attestation-agent:{agent_id}:day", 86400, self.attestation_per_day),
        ]
        if self._redis is None:
            return self._local.check(limits)
        keys = [
            f"aegis:attestation-quota:{{{agent_id}}}:{identity}:{window}"
            for identity, window, _limit in limits
        ]
        args = []
        for _identity, window, limit in limits:
            args.extend((str(limit), str(window)))
        result = self._redis.eval(_FIXED_WINDOW_SCRIPT, len(keys), *keys, *args)
        return bool(int(result[0])), max(1, int(result[1]))


class GlobalIPRateLimiter:
    """Limit API request volume by the network peer address, without trusting XFF."""

    def __init__(self, redis_url: str | None, *, per_minute: int = 600, redis_client=None):
        if per_minute < 1:
            raise ValueError("IP rate limit must be positive")
        self.per_minute = per_minute
        self._local = _LocalFixedWindows()
        self._redis = redis_client
        if self._redis is None and redis_url:
            if Redis is None:
                raise RuntimeError("redis package is required when AEGIS_REDIS_URL is set")
            self._redis = Redis.from_url(
                redis_url, socket_connect_timeout=2, socket_timeout=2
            )

    def ping(self) -> bool:
        return True if self._redis is None else bool(self._redis.ping())

    def check(self, peer_ip: str) -> tuple[bool, int]:
        """Apply a fixed-window limit using a one-way hash of the peer IP."""
        identity = hashlib.sha256(peer_ip.encode("utf-8")).hexdigest()
        if self._redis is None:
            return self._local.check([(f"ip:{identity}", 60, self.per_minute)])
        result = self._redis.eval(
            _FIXED_WINDOW_SCRIPT,
            1,
            f"aegis:quota:ip:{identity}:minute",
            str(self.per_minute),
            "60",
        )
        return bool(int(result[0])), max(1, int(result[1]))


class GlobalIPRateLimitMiddleware(BaseHTTPMiddleware):
    """Apply a shared IP rate limit before API route processing."""

    def __init__(self, app, *, limiter: GlobalIPRateLimiter):
        super().__init__(app)
        self.limiter = limiter

    async def dispatch(self, request: Request, call_next):
        if request.url.path not in {"/health", "/ready"}:
            peer = request.client.host if request.client else "unknown"
            try:
                allowed, retry_after = self.limiter.check(peer)
            except Exception:
                return JSONResponse(
                    status_code=503,
                    content={"detail": "API abuse protection temporarily unavailable"},
                    headers={"Retry-After": "5"},
                )
            if not allowed:
                return JSONResponse(
                    status_code=429,
                    content={"detail": "API request rate limit exceeded"},
                    headers={"Retry-After": str(retry_after)},
                )
        return await call_next(request)


def enforce_attestation_challenge_quota(
    request: Request,
    agent: AuthenticatedAgent = Depends(authenticate_agent),  # noqa: B008
) -> AuthenticatedAgent:
    """Authenticate first, then apply a strict per-agent challenge issuance quota."""
    try:
        allowed, retry_after = request.app.state.agent_quota_limiter.check_attestation_challenge(
            agent.agent_id
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Attestation issuance protection temporarily unavailable",
            headers={"Retry-After": "5"},
        ) from exc
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Attestation challenge issuance limit exceeded",
            headers={"Retry-After": str(retry_after)},
        )
    return agent


def enforce_agent_quota(
    request: Request,
    agent: AuthenticatedAgent = Depends(authenticate_agent),  # noqa: B008
) -> AuthenticatedAgent:
    """Authenticate first, then charge verified agent and tenant identities."""
    try:
        allowed, retry_after = request.app.state.agent_quota_limiter.check(
            agent.agent_id, agent.organization_id
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Ingestion protection temporarily unavailable",
            headers={"Retry-After": "5"},
        ) from exc
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Agent or tenant ingestion quota exceeded",
            headers={"Retry-After": str(retry_after)},
        )
    return agent
