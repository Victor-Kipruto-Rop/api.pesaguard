import sys
from types import SimpleNamespace

import pytest


def test_sliding_window_rate_limiter_enforces_rolling_window(monkeypatch):
    from rate_limiter import SlidingWindowRateLimiter

    now = [100.0]
    monkeypatch.setattr("rate_limiter.time.monotonic", lambda: now[0])
    limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=10)

    first = limiter.is_allowed("client", "transactions:create")
    now[0] = 101.0
    second = limiter.is_allowed("client", "transactions:create")
    now[0] = 102.0
    blocked = limiter.is_allowed("client", "transactions:create")

    assert first == (True, {"remaining": 1, "limit": 2, "retry_after": 0, "window_seconds": 10})
    assert second == (True, {"remaining": 0, "limit": 2, "retry_after": 0, "window_seconds": 10})
    assert blocked == (False, {"remaining": 0, "limit": 2, "retry_after": 8, "window_seconds": 10})

    now[0] = 110.0
    after_first_expires = limiter.is_allowed("client", "transactions:create")
    assert after_first_expires == (
        True,
        {"remaining": 0, "limit": 2, "retry_after": 0, "window_seconds": 10},
    )


def test_sliding_window_rate_limiter_separates_client_and_endpoint_buckets():
    from rate_limiter import SlidingWindowRateLimiter

    limiter = SlidingWindowRateLimiter(max_requests=1, window_seconds=30)

    assert limiter.is_allowed("client-a", "transactions:create")[0] is True
    assert limiter.is_allowed("client-a", "transactions:create")[0] is False
    assert limiter.is_allowed("client-b", "transactions:create")[0] is True
    assert limiter.is_allowed("client-a", "transactions:read")[0] is True


def test_redis_sliding_window_limiter_uses_an_atomic_script_and_hashed_key(monkeypatch):
    from rate_limiter import RedisSlidingWindowRateLimiter

    calls = {}

    class Client:
        def register_script(self, script):
            calls["script"] = script

            def execute(*, keys, args, client):
                calls.update(keys=keys, args=args, client=client)
                return [1, 1, 2, 0]

            return execute

    client = Client()
    redis_module = SimpleNamespace(
        from_url=lambda *args, **kwargs: client,
        exceptions=SimpleNamespace(RedisError=type("RedisError", (Exception,), {})),
    )
    monkeypatch.setitem(sys.modules, "redis", redis_module)
    limiter = RedisSlidingWindowRateLimiter(
        max_requests=2,
        window_seconds=30,
        redis_url="redis://redis.example",
    )

    allowed, details = limiter.is_allowed("private-client", "transactions:create")

    assert allowed is True
    assert details == {"remaining": 1, "limit": 2, "retry_after": 0, "window_seconds": 30}
    assert "ZREMRANGEBYSCORE" in calls["script"]
    assert "TIME" in calls["script"]
    assert calls["args"][:2] == [2, 30_000]
    assert "private-client" not in calls["keys"][0]


def test_redis_sliding_window_limiter_surfaces_backend_failure_as_unavailable(monkeypatch):
    from rate_limiter import (
        RedisSlidingWindowRateLimiter,
        SlidingWindowRateLimiterUnavailable,
    )

    redis_error = type("RedisError", (Exception,), {})

    class Client:
        def register_script(self, _script):
            def fail(**_kwargs):
                raise redis_error("backend unavailable")

            return fail

    client = Client()
    redis_module = SimpleNamespace(
        from_url=lambda *args, **kwargs: client,
        exceptions=SimpleNamespace(RedisError=redis_error),
    )
    monkeypatch.setitem(sys.modules, "redis", redis_module)
    limiter = RedisSlidingWindowRateLimiter(
        max_requests=2,
        window_seconds=30,
        redis_url="redis://redis.example",
    )

    with pytest.raises(SlidingWindowRateLimiterUnavailable):
        limiter.is_allowed("client", "transactions:create")


def test_redis_sliding_window_limiter_surfaces_connection_setup_failure(monkeypatch):
    from rate_limiter import (
        RedisSlidingWindowRateLimiter,
        SlidingWindowRateLimiterUnavailable,
    )

    redis_error = type("RedisError", (Exception,), {})
    redis_module = SimpleNamespace(
        from_url=lambda *args, **kwargs: (_ for _ in ()).throw(
            redis_error("backend unavailable")
        ),
        exceptions=SimpleNamespace(RedisError=redis_error),
    )
    monkeypatch.setitem(sys.modules, "redis", redis_module)
    limiter = RedisSlidingWindowRateLimiter(
        max_requests=2,
        window_seconds=30,
        redis_url="redis://redis.example",
    )

    with pytest.raises(SlidingWindowRateLimiterUnavailable):
        limiter.is_allowed("client", "transactions:create")


@pytest.mark.parametrize(
    ("max_requests", "window_seconds"),
    [(0, 60), (1, 0), (True, 60), (1, False)],
)
def test_sliding_window_rate_limiter_rejects_invalid_policy(max_requests, window_seconds):
    from rate_limiter import SlidingWindowRateLimiter

    with pytest.raises(ValueError):
        SlidingWindowRateLimiter(max_requests=max_requests, window_seconds=window_seconds)
