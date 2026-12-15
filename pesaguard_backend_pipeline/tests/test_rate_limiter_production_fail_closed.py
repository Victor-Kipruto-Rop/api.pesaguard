"""Production rate limiting must not downgrade to per-process memory."""

import rate_limiter as rate_limiter_module
from rate_limiter import RateLimiter


def test_production_rate_limiter_fails_closed_without_redis(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    for name in ("PESAGUARD_ENV", "ENVIRONMENT", "FLASK_ENV"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(rate_limiter_module, "ENABLE_REDIS_RATE_LIMITING", False)

    limiter = RateLimiter()
    allowed, status = limiter.is_allowed("tenant-1", "login")

    assert limiter.fail_closed is True
    assert allowed is False
    assert status["unavailable"] is True
    assert status["retry_after"] == 1


def test_development_can_explicitly_use_memory_when_redis_unavailable(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    for name in ("PESAGUARD_ENV", "ENVIRONMENT", "FLASK_ENV"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(rate_limiter_module, "ENABLE_REDIS_RATE_LIMITING", False)

    limiter = RateLimiter(fail_closed=False)
    allowed, status = limiter.is_allowed("local-client", "test")

    assert allowed is True
    assert "unavailable" not in status


def test_staging_keeps_critical_rate_limits_fail_closed(monkeypatch):
    from flask import Flask
    monkeypatch.setattr(rate_limiter_module, "runtime_environment", lambda: "staging")
    monkeypatch.setattr(rate_limiter_module, "ENABLE_REDIS_RATE_LIMITING", False)
    app = Flask(__name__)

    @app.get("/protected")
    @rate_limiter_module.rate_limit(endpoint_name="staging-session-check")
    def protected():
        raise AssertionError("request must not enter an unprotected handler")

    response = app.test_client().get("/protected")
    assert response.status_code == 503
    assert response.headers["Retry-After"] == "1"
    assert response.headers["Cache-Control"] == "no-store"


def test_route_limits_keep_independent_capacity_and_return_headers(monkeypatch):
    from flask import Flask
    monkeypatch.setattr(rate_limiter_module, "runtime_environment", lambda: "development")
    monkeypatch.setattr(rate_limiter_module, "ENABLE_REDIS_RATE_LIMITING", False)
    limiter = rate_limiter_module.TokenBucketRateLimiter()
    monkeypatch.setattr(rate_limiter_module, "_memory_limiter", limiter)
    monkeypatch.setattr(rate_limiter_module.time, "time", lambda: 5000.0)
    app = Flask(__name__)

    @app.get("/email")
    @rate_limiter_module.rate_limit(max_requests_per_minute=1)
    def email():
        return {"ok": True}, 202

    @app.get("/sessions")
    @rate_limiter_module.rate_limit(max_requests_per_minute=2)
    def sessions():
        return {"ok": True}, 200

    client = app.test_client()
    assert client.get("/email").headers["X-RateLimit-Limit"] == "1"
    assert client.get("/sessions").headers["X-RateLimit-Remaining"] == "1"
    throttled = client.get("/email")
    assert throttled.status_code == 429 and throttled.headers["Retry-After"] == "60"
    assert throttled.headers["Cache-Control"] == "no-store"
    assert client.get("/sessions").status_code == 200
    assert client.get("/sessions").status_code == 429
