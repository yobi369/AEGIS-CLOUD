from uuid import uuid4

from aegis_cloud.rate_limits import AgentQuotaLimiter


def test_local_quota_is_scoped_to_agent_identity():
    limiter = AgentQuotaLimiter(None, per_minute=1, per_day=10)
    first_agent = uuid4()
    second_agent = uuid4()

    assert limiter.check(first_agent)[0] is True
    allowed, retry_after = limiter.check(first_agent)
    assert allowed is False
    assert retry_after >= 1
    assert limiter.check(second_agent)[0] is True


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
