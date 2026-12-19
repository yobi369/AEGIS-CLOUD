from uuid import uuid4

from fastapi.testclient import TestClient

from aegis_cloud.config import Settings
from aegis_cloud.main import create_app
from aegis_cloud.rate_limits import AgentQuotaLimiter, GlobalIPRateLimiter


def test_local_agent_quota_is_scoped_to_agent_identity():
    limiter = AgentQuotaLimiter(None, per_minute=1, per_day=10)
    first_agent = uuid4()
    second_agent = uuid4()

    assert limiter.check(first_agent)[0] is True
    allowed, retry_after = limiter.check(first_agent)
    assert allowed is False
    assert retry_after >= 1
    assert limiter.check(second_agent)[0] is True


def test_tenant_quota_is_shared_across_agents_but_isolated_between_tenants():
    limiter = AgentQuotaLimiter(
        None,
        per_minute=10,
        per_day=100,
        tenant_per_minute=1,
        tenant_per_day=100,
    )
    tenant_one, tenant_two = uuid4(), uuid4()
    first_agent, second_agent, third_agent = uuid4(), uuid4(), uuid4()

    assert limiter.check(first_agent, tenant_one)[0] is True
    allowed, retry_after = limiter.check(second_agent, tenant_one)
    assert allowed is False
    assert retry_after >= 1
    assert limiter.check(third_agent, tenant_two)[0] is True


def test_redis_failure_is_not_treated_as_unlimited_access():
    class BrokenRedis:
        def eval(self, *_args):
            raise ConnectionError("redis unavailable")

    limiter = AgentQuotaLimiter(
        None, per_minute=10, per_day=100, redis_client=BrokenRedis()
    )
    try:
        limiter.check(uuid4())
    except ConnectionError:
        pass
    else:
        raise AssertionError("Redis failure was incorrectly treated as allowed")


def test_redis_quota_script_is_atomic_and_shared_when_service_is_available():
    import os

    import pytest
    from redis import Redis

    redis_url = os.environ.get("AEGIS_TEST_REDIS_URL")
    if not redis_url:
        pytest.skip("Redis integration service is not configured")
    client = Redis.from_url(redis_url)
    first_agent, second_agent = uuid4(), uuid4()
    tenant_id = uuid4()
    limiter = AgentQuotaLimiter(
        None,
        per_minute=10,
        per_day=100,
        tenant_per_minute=1,
        tenant_per_day=100,
        redis_client=client,
    )
    assert limiter.check(first_agent, tenant_id)[0] is True
    assert limiter.check(second_agent, tenant_id)[0] is False
    assert limiter.check(uuid4(), uuid4())[0] is True
    ip_limiter = GlobalIPRateLimiter(None, per_minute=1, redis_client=client)
    peer_ip = f"test-peer-{uuid4()}"
    assert ip_limiter.check(peer_ip)[0] is True
    assert ip_limiter.check(peer_ip)[0] is False


def test_global_ip_limiter_separates_peers_and_limits_same_peer():
    limiter = GlobalIPRateLimiter(None, per_minute=1)
    assert limiter.check("192.0.2.10")[0] is True
    allowed, retry_after = limiter.check("192.0.2.10")
    assert allowed is False
    assert retry_after >= 1
    assert limiter.check("192.0.2.11")[0] is True


def test_global_api_middleware_limits_requests_but_keeps_health_probes_available():
    app = create_app(
        Settings(
            environment="test",
            database_url="sqlite://",
            api_ip_per_minute=1,
        )
    )
    client = TestClient(app)

    assert client.get("/health").status_code == 200
    assert client.get("/health").status_code == 200
    assert client.get("/docs").status_code == 200
    limited = client.get("/docs")
    assert limited.status_code == 429
    assert limited.headers["retry-after"].isdigit()



def test_attestation_challenge_quota_is_agent_scoped_and_separate():
    limiter = AgentQuotaLimiter(
        None,
        per_minute=100,
        per_day=1000,
        attestation_per_minute=1,
        attestation_per_day=5,
    )
    first_agent, second_agent = uuid4(), uuid4()
    assert limiter.check(first_agent)[0] is True
    assert limiter.check_attestation_challenge(first_agent)[0] is True
    allowed, retry_after = limiter.check_attestation_challenge(first_agent)
    assert allowed is False
    assert retry_after >= 1
    assert limiter.check_attestation_challenge(second_agent)[0] is True


def test_attestation_challenge_quota_fails_closed_when_redis_is_unavailable():
    class BrokenRedis:
        def eval(self, *_args):
            raise ConnectionError("redis unavailable")

    limiter = AgentQuotaLimiter(
        None,
        attestation_per_minute=1,
        attestation_per_day=5,
        redis_client=BrokenRedis(),
    )
    try:
        limiter.check_attestation_challenge(uuid4())
    except ConnectionError:
        pass
    else:
        raise AssertionError("Redis failure was incorrectly treated as allowed")
