from __future__ import annotations

import importlib
import sys
import time
import types


def _reload_health(monkeypatch, **environment):
    for name, value in environment.items():
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)
    import health

    return importlib.reload(health)


def _healthy(status="ok"):
    return {
        "status": status,
        "classification": "healthy" if status == "ok" else status,
        "required": True,
    }


def test_missing_database_does_not_prevent_liveness_module_import(monkeypatch):
    health = _reload_health(
        monkeypatch,
        DATABASE_URL=None,
        PESAGUARD_ENVIRONMENT="production",
    )

    result = health.check_database_connection()

    assert result["database"]["classification"] == "not_configured"
    assert result["database"]["required"] is True


def test_postgres_health_config_normalizes_render_url_and_requires_tls(monkeypatch):
    health = _reload_health(
        monkeypatch,
        PESAGUARD_ENVIRONMENT="production",
        DATABASE_URL="postgres://user:secret@db.example.invalid:5432/pesaguard",
        PESAGUARD_DATABASE_SSLMODE=None,
    )

    engine = health._database_engine(
        "postgres://user:secret@db.example.invalid:5432/pesaguard",
        timeout=1,
    )
    try:
        assert engine.url.drivername == "postgresql+psycopg2"
        assert engine.url.query["sslmode"] == "require"
    finally:
        engine.dispose()


def test_database_sslmode_rejects_unknown_values_without_echoing_connection_url(monkeypatch):
    secret_url = "postgresql://user:secret@db.example.invalid/pesaguard"
    health = _reload_health(
        monkeypatch,
        PESAGUARD_ENVIRONMENT="production",
        DATABASE_URL=secret_url,
        PESAGUARD_DATABASE_SSLMODE="invalid",
    )

    try:
        health._normalize_database_url(secret_url)
    except ValueError as exc:
        assert str(exc) == "database_sslmode_invalid"
        assert "secret" not in str(exc)
    else:
        raise AssertionError("invalid SSL mode must be rejected")


def test_missing_kafka_and_redis_do_not_fall_back_to_localhost(monkeypatch):
    health = _reload_health(
        monkeypatch,
        DATABASE_URL="sqlite:///:memory:",
        KAFKA_BOOTSTRAP_SERVERS=None,
        REDIS_URL=None,
        PESAGUARD_ENVIRONMENT="production",
    )

    kafka = health.check_kafka_connectivity()
    redis = health.check_redis_connectivity()

    assert kafka["kafka"]["classification"] == "not_configured"
    assert redis["redis"]["classification"] == "not_configured"
    assert health.KAFKA_BOOTSTRAP_SERVERS == ""
    assert health.REDIS_URL == ""


def test_kafka_readiness_checks_existing_broker_metadata_without_publishing(monkeypatch):
    health = _reload_health(
        monkeypatch,
        DATABASE_URL="sqlite:///:memory:",
        KAFKA_BOOTSTRAP_SERVERS="broker.example.invalid:9092",
        KAFKA_SECURITY_PROTOCOL="PLAINTEXT",
        PESAGUARD_ENVIRONMENT="development",
    )
    calls = []

    class FakeAdmin:
        def __init__(self, **options):
            calls.append(("connect", options))

        def list_topics(self):
            calls.append(("list_topics", None))
            return {"pesaguard.transactions.raw"}

        def close(self):
            calls.append(("close", None))

    monkeypatch.setattr(health, "kafka_client_config", lambda: {
        "bootstrap_servers": ["broker.example.invalid:9092"],
        "security_protocol": "PLAINTEXT",
    })
    monkeypatch.setitem(
        sys.modules,
        "kafka.admin",
        types.SimpleNamespace(KafkaAdminClient=FakeAdmin),
    )

    result = health.check_kafka_connectivity(timeout=0.1)

    assert result["kafka"]["classification"] == "healthy"
    assert [name for name, _ in calls] == ["connect", "list_topics", "close"]


def test_unconfigured_optional_daraja_does_not_block_required_dependencies(monkeypatch):
    health = _reload_health(
        monkeypatch,
        DATABASE_URL="sqlite:///:memory:",
        PESAGUARD_ENVIRONMENT="production",
        DARAJA_CONSUMER_KEY=None,
        DARAJA_CONSUMER_SECRET=None,
    )
    monkeypatch.setattr(health, "check_database_connection", lambda: {
        "status": "ok",
        "database": _healthy(),
    })
    monkeypatch.setattr(health, "check_kafka_connectivity", lambda: {
        "status": "ok",
        "kafka": _healthy(),
    })
    monkeypatch.setattr(health, "check_redis_connectivity", lambda: {
        "status": "ok",
        "redis": _healthy(),
    })
    monkeypatch.setattr(health, "check_daraja_connectivity", lambda: {
        "status": "not_configured",
        "daraja": {
            "status": "not_configured",
            "classification": "not_configured",
            "required": False,
            "diagnostic": "credentials_missing",
        },
    })
    monkeypatch.setattr(health, "check_worker_heartbeats", lambda: {
        "status": "not_configured",
        "workers": {
            "status": "not_configured",
            "classification": "not_configured",
            "required": False,
            "diagnostic": "worker_heartbeats_missing",
        },
    })
    monkeypatch.setattr(health, "check_observability", lambda: {
        "status": "not_configured",
        "observability": {
            "status": "not_configured",
            "classification": "not_configured",
            "required": False,
            "diagnostic": "exporters_not_configured",
        },
    })

    payload = health.build_health_payload()

    assert payload["ready"] is True
    assert payload["status"] == "ok"
    assert payload["checks"]["daraja"]["classification"] == "not_configured"
    assert payload["checks"]["daraja"]["required"] is False


def test_dependency_probe_batch_has_a_bounded_total_duration(monkeypatch):
    health = _reload_health(
        monkeypatch,
        DATABASE_URL="sqlite:///:memory:",
        PESAGUARD_HEALTH_CHECK_TIMEOUT_SECONDS="0.05",
    )

    def slow_failure():
        time.sleep(0.25)
        return {"status": "failed", "database": {"status": "failed"}}

    monkeypatch.setattr(health, "check_database_connection", slow_failure)
    monkeypatch.setattr(health, "check_kafka_connectivity", slow_failure)
    monkeypatch.setattr(health, "check_redis_connectivity", slow_failure)
    monkeypatch.setattr(health, "check_daraja_connectivity", slow_failure)
    started = time.monotonic()

    payload = health.build_health_payload()

    assert time.monotonic() - started < 0.15
    assert payload["ready"] is False
    assert payload["checks"]["database"]["diagnostic"] == "probe_timeout"


def test_public_health_sanitizer_keeps_classification_not_diagnostics():
    from health import sanitize_health_payload

    payload = {
        "status": "failed",
        "ready": False,
        "release": "revision",
        "checks": {
            "database": {
                "status": "failed",
                "classification": "failed",
                "required": True,
                "diagnostic": "database_url_contains_password",
            }
        },
    }

    sanitized = sanitize_health_payload(payload)

    assert sanitized["checks"]["database"] == {
        "status": "failed",
        "classification": "failed",
        "required": True,
    }
    assert "diagnostic" not in repr(sanitized)
