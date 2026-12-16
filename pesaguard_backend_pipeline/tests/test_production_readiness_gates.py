import importlib
import threading


def _reload_health(monkeypatch, **environment):
    for name, value in environment.items():
        monkeypatch.setenv(name, value)
    import health

    return importlib.reload(health)


def test_production_requires_redis_and_kafka_for_readiness(monkeypatch):
    health = _reload_health(
        monkeypatch,
        PESAGUARD_ENVIRONMENT="production",
        DATABASE_URL="sqlite:///:memory:",
        DARAJA_CONSUMER_KEY="",
        DARAJA_CONSUMER_SECRET="",
    )
    monkeypatch.setattr(health, "check_database_connection", lambda: {
        "status": "ok",
        "database": {"status": "ok", "type": "sql"},
    })
    monkeypatch.setattr(health, "check_kafka_connectivity", lambda: {
        "status": "failed",
        "kafka": {"status": "failed", "error": "broker unavailable"},
    })
    monkeypatch.setattr(health, "check_redis_connectivity", lambda: {
        "status": "failed",
        "redis": {"status": "failed", "error": "redis unavailable"},
    })
    monkeypatch.setattr(health, "check_daraja_connectivity", lambda: {
        "status": "degraded",
        "daraja": {"status": "degraded", "reason": "credentials_not_configured"},
    })

    payload = health.build_health_payload()

    assert health.KAFKA_REQUIRED_FOR_OK is True
    assert health.REDIS_REQUIRED_FOR_OK is True
    assert payload["status"] == "degraded"
    assert payload["checks"]["kafka"]["status"] == "failed"
    assert payload["checks"]["redis"]["status"] == "failed"


def test_staging_requires_redis_and_kafka_for_readiness(monkeypatch):
    health = _reload_health(
        monkeypatch,
        PESAGUARD_ENVIRONMENT="staging",
        DATABASE_URL="sqlite:///:memory:",
        DARAJA_CONSUMER_KEY="",
        DARAJA_CONSUMER_SECRET="",
    )

    assert health.KAFKA_REQUIRED_FOR_OK is True
    assert health.REDIS_REQUIRED_FOR_OK is True


def test_daraja_health_cache_cannot_outlive_status_measurement(monkeypatch):
    health = _reload_health(
        monkeypatch,
        PESAGUARD_ENVIRONMENT="test",
        DATABASE_URL="sqlite:///:memory:",
        PESAGUARD_DARAJA_HEALTH_CACHE_SECONDS="180",
        DARAJA_CONSUMER_KEY="test-key",
        DARAJA_CONSUMER_SECRET="test-secret",
    )
    assert health.DARAJA_CHECK_CACHE_SECONDS == 60
    clock = [1000.0]
    monkeypatch.setattr(health.time, "monotonic", lambda: clock[0])

    class Response:
        status_code = 200

        def json(self):
            return {"access_token": "test-only-token"}

    calls = []
    monkeypatch.setattr(health.requests, "get", lambda *args, **kwargs: calls.append(1) or Response())
    first = health.check_daraja_connectivity()
    assert first["daraja"]["checkedAt"]
    clock[0] += 59
    assert health.check_daraja_connectivity() == first
    clock[0] += 1
    assert health.check_daraja_connectivity()["daraja"]["checkedAt"]
    assert len(calls) == 2


def test_production_reports_ok_when_required_dependencies_are_healthy(monkeypatch):
    health = _reload_health(
        monkeypatch,
        PESAGUARD_ENVIRONMENT="production",
        DATABASE_URL="sqlite:///:memory:",
        DARAJA_CONSUMER_KEY="configured",
        DARAJA_CONSUMER_SECRET="configured",
    )
    monkeypatch.setattr(health, "check_database_connection", lambda: {
        "status": "ok",
        "database": {"status": "ok", "type": "sql"},
    })
    monkeypatch.setattr(health, "check_kafka_connectivity", lambda: {
        "status": "ok",
        "kafka": {"status": "ok"},
    })
    monkeypatch.setattr(health, "check_redis_connectivity", lambda: {
        "status": "ok",
        "redis": {"status": "ok"},
    })
    monkeypatch.setattr(health, "check_daraja_connectivity", lambda: {
        "status": "ok",
        "daraja": {"status": "ok"},
    })

    assert health.build_health_payload()["status"] == "ok"


def test_development_keeps_redis_and_kafka_optional(monkeypatch):
    health = _reload_health(
        monkeypatch,
        PESAGUARD_ENVIRONMENT="development",
        DATABASE_URL="sqlite:///:memory:",
    )
    monkeypatch.setattr(health, "check_database_connection", lambda: {
        "status": "ok",
        "database": {"status": "ok", "type": "sql"},
    })
    monkeypatch.setattr(health, "check_kafka_connectivity", lambda: {
        "status": "failed",
        "kafka": {"status": "failed", "error": "not configured"},
    })
    monkeypatch.setattr(health, "check_redis_connectivity", lambda: {
        "status": "failed",
        "redis": {"status": "failed", "error": "not configured"},
    })
    monkeypatch.setattr(health, "check_daraja_connectivity", lambda: {
        "status": "degraded",
        "daraja": {"status": "degraded", "reason": "credentials_not_configured"},
    })

    payload = health.build_health_payload()

    assert health.KAFKA_REQUIRED_FOR_OK is False
    assert health.REDIS_REQUIRED_FOR_OK is False
    assert payload["status"] == "degraded"


def test_explicit_health_gate_overrides_environment_default(monkeypatch):
    health = _reload_health(
        monkeypatch,
        PESAGUARD_ENVIRONMENT="development",
        PESAGUARD_HEALTH_REQUIRE_KAFKA="1",
        PESAGUARD_HEALTH_REQUIRE_REDIS="1",
        DATABASE_URL="sqlite:///:memory:",
    )

    assert health.KAFKA_REQUIRED_FOR_OK is True
    assert health.REDIS_REQUIRED_FOR_OK is True


def test_release_revision_is_reported_and_survives_public_health_sanitization(monkeypatch):
    revision = "a" * 40
    health = _reload_health(
        monkeypatch,
        PESAGUARD_ENVIRONMENT="development",
        PESAGUARD_BUILD_REVISION=revision,
        DATABASE_URL="sqlite:///:memory:",
    )
    monkeypatch.setattr(health, "check_database_connection", lambda: {
        "status": "ok",
        "database": {"status": "ok", "url": "postgresql://user:secret@db"},
    })
    monkeypatch.setattr(health, "check_kafka_connectivity", lambda: {
        "status": "ok", "kafka": {"status": "ok"},
    })
    monkeypatch.setattr(health, "check_redis_connectivity", lambda: {
        "status": "ok", "redis": {"status": "ok"},
    })
    monkeypatch.setattr(health, "check_daraja_connectivity", lambda: {
        "status": "ok", "daraja": {"status": "ok"},
    })

    payload = health.build_health_payload()
    sanitized = health.sanitize_health_payload(payload)

    assert payload["release"] == revision
    assert sanitized["release"] == revision
    assert "url" not in sanitized["checks"]["database"]


def test_health_dependencies_are_checked_concurrently(monkeypatch):
    health = _reload_health(
        monkeypatch,
        PESAGUARD_ENVIRONMENT="development",
        DATABASE_URL="sqlite:///:memory:",
        DARAJA_CONSUMER_KEY="configured",
        DARAJA_CONSUMER_SECRET="configured",
    )
    barrier = threading.Barrier(4)

    def successful_check(name):
        barrier.wait(timeout=5)
        return {"status": "ok", name: {"status": "ok"}}

    monkeypatch.setattr(health, "check_database_connection", lambda: successful_check("database"))
    monkeypatch.setattr(health, "check_kafka_connectivity", lambda: successful_check("kafka"))
    monkeypatch.setattr(health, "check_redis_connectivity", lambda: successful_check("redis"))
    monkeypatch.setattr(health, "check_daraja_connectivity", lambda: successful_check("daraja"))

    assert health.build_health_payload()["status"] == "ok"


def test_health_check_timeout_marks_the_dependency_failed(monkeypatch):
    health = _reload_health(
        monkeypatch,
        PESAGUARD_ENVIRONMENT="development",
        DATABASE_URL="sqlite:///:memory:",
        DARAJA_CONSUMER_KEY="configured",
        DARAJA_CONSUMER_SECRET="configured",
    )
    monkeypatch.setattr(health, "HEALTH_CHECK_TOTAL_TIMEOUT_SECONDS", 0.05)
    blocked = threading.Event()
    monkeypatch.setattr(health, "check_database_connection", lambda: {
        "status": "ok",
        "database": {"status": "ok", "type": "sql"},
    })
    monkeypatch.setattr(health, "check_kafka_connectivity", lambda: {
        "status": "ok",
        "kafka": {"status": "ok"},
    })

    def delayed_redis_check():
        blocked.wait(timeout=1)
        return {"status": "ok", "redis": {"status": "ok"}}

    monkeypatch.setattr(health, "check_redis_connectivity", delayed_redis_check)
    monkeypatch.setattr(health, "check_daraja_connectivity", lambda: {
        "status": "ok",
        "daraja": {"status": "ok"},
    })

    payload = health.build_health_payload()
    blocked.set()

    assert payload["checks"]["redis"] == {
        "status": "failed",
        "error": "health check timed out",
    }
