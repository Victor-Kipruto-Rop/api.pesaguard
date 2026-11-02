from fastapi.testclient import TestClient


def test_api_root_identifies_backend_and_lists_health_routes():
    from pesaguard_backend_pipeline import fastapi_app

    response = TestClient(fastapi_app.app).get("/")

    assert response.status_code == 200
    assert response.json() == {
        "service": "PesaGuard API",
        "status": "running",
        "message": "The API process is running. Dependency readiness is reported by /health.",
        "health": "/health",
        "liveness": "/livez",
    }
    assert response.headers["Cache-Control"] == "no-store"


def test_health_response_compresses_large_payloads(monkeypatch):
    from pesaguard_backend_pipeline import fastapi_app

    monkeypatch.setattr(fastapi_app, "build_health_payload", lambda: {
        "status": "ok",
        "service": "pesaguard",
        "checks": {
            f"check-{index}": {"status": "ok", "details": "healthy dependency"}
            for index in range(20)
        },
    })

    response = TestClient(fastapi_app.app).get(
        "/health",
        headers={"Accept-Encoding": "gzip"},
    )

    assert response.status_code == 200
    assert response.headers["content-encoding"] == "gzip"


def test_liveness_succeeds_without_checking_external_dependencies(monkeypatch):
    from pesaguard_backend_pipeline import fastapi_app

    def dependency_probe_must_not_run():
        raise AssertionError("Liveness must not probe dependencies")

    monkeypatch.setattr(fastapi_app, "build_health_payload", dependency_probe_must_not_run)

    response = TestClient(fastapi_app.app).get("/live")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert response.headers["Cache-Control"] == "no-store"


def test_startup_reports_application_startup_state():
    from pesaguard_backend_pipeline import fastapi_app

    response = TestClient(fastapi_app.app).get("/startup")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert response.headers["Cache-Control"] == "no-store"


def test_readiness_returns_sanitized_health_when_dependencies_are_ready(monkeypatch):
    from pesaguard_backend_pipeline import fastapi_app

    monkeypatch.setattr(fastapi_app, "build_health_payload", lambda: {
        "status": "ok",
        "service": "pesaguard",
        "checks": {
            "database": {"status": "ok"},
            "kafka": {"status": "ok", "broker": "internal-broker"},
            "kra": {"status": "ok", "access_token": "private-token"},
        },
    })

    response = TestClient(fastapi_app.app).get("/ready")

    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    assert response.json() == {
        "status": "ok",
        "service": "pesaguard",
        "checks": {
            "database": {"status": "ok"},
            "kafka": {"status": "ok"},
            "kra": {"status": "ok"},
        },
    }
    assert b"internal-broker" not in response.content
    assert b"private-token" not in response.content


def test_readiness_returns_service_unavailable_for_degraded_dependencies(monkeypatch):
    from pesaguard_backend_pipeline import fastapi_app

    monkeypatch.setattr(fastapi_app, "build_health_payload", lambda: {
        "status": "degraded",
        "service": "pesaguard",
        "checks": {
            "database": {"status": "ok"},
            "kafka": {"status": "failed", "error": "internal broker details"},
        },
    })

    response = TestClient(fastapi_app.app).get("/ready")

    assert response.status_code == 503
    assert response.headers["Cache-Control"] == "no-store"
    assert response.json() == {
        "status": "degraded",
        "service": "pesaguard",
        "checks": {
            "database": {"status": "ok"},
            "kafka": {"status": "failed"},
        },
    }
    assert b"internal broker details" not in response.content


def test_health_reports_dependency_failure_with_service_unavailable(monkeypatch):
    from pesaguard_backend_pipeline import fastapi_app

    monkeypatch.setattr(fastapi_app, "build_health_payload", lambda: {
        "status": "failed",
        "service": "pesaguard",
        "checks": {
            "database": {"status": "failed", "error": "private database details"},
        },
    })

    response = TestClient(fastapi_app.app).get("/health")

    assert response.status_code == 503
    assert response.headers["Cache-Control"] == "no-store"
    assert response.json() == {
        "status": "failed",
        "service": "pesaguard",
        "checks": {"database": {"status": "failed"}},
    }
    assert b"private database details" not in response.content


def test_health_exposes_all_checks_and_keeps_unmeasured_capabilities_unknown(monkeypatch):
    import health as health_module

    from pesaguard_backend_pipeline import fastapi_app

    monkeypatch.setattr(health_module, "check_database_connection", lambda: {
        "status": "ok",
        "database": {"status": "ok", "type": "postgresql"},
    })
    monkeypatch.setattr(health_module, "check_kafka_connectivity", lambda: {
        "status": "ok",
        "kafka": {"status": "ok"},
    })
    monkeypatch.setattr(health_module, "check_redis_connectivity", lambda: {
        "status": "ok",
        "redis": {"status": "ok"},
    })
    monkeypatch.setattr(health_module, "check_daraja_connectivity", lambda: {
        "status": "ok",
        "daraja": {"status": "ok"},
    })
    monkeypatch.setattr(health_module, "check_kra_connectivity", lambda: {
        "status": "disabled",
        "kra": {"status": "disabled"},
    })
    monkeypatch.setattr(health_module, "check_webhook_ingestion_configuration", lambda: {
        "status": "ok",
        "webhook_ingestion": {"status": "ok"},
    })
    monkeypatch.setattr(health_module, "RECONCILIATION_HEALTH_ENABLED", True)
    monkeypatch.setattr(health_module, "check_reconciliation_worker_health", lambda: {
        "status": "ok",
        "reconciliation": {"status": "ok"},
    })
    monkeypatch.setattr(health_module, "health_telemetry_snapshot", dict)
    monkeypatch.setattr(fastapi_app, "build_health_payload", health_module.build_health_payload)

    response = TestClient(fastapi_app.app).get("/health")

    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    checks = {check["id"]: check for check in response.json()["healthChecks"]}
    assert len(checks) == 60
    assert checks["postgresql-database-health"]["status"] == "operational"
    assert checks["redis-health"]["status"] == "operational"
    assert checks["reconciliation-engine-health"]["status"] == "operational"
    assert checks["integration-connectivity-status"]["status"] == "operational"
    assert checks["background-worker-health"]["status"] == "unknown"
    assert checks["authentication-service-health"]["status"] == "unknown"
    assert checks["api-response-latency"]["status"] == "unknown"
    assert checks["health-check-history"]["status"] == "unknown"
    assert checks["health-check-response-time"]["status"] == "operational"
    assert checks["health-check-response-time"]["value"] >= 0
    assert response.json()["checks"]["database_pool"]["status"] == "unknown"
    assert response.json()["checks"]["authentication"]["status"] == "unknown"
    assert response.json()["checks"]["configuration"]["status"] == "unknown"


def test_health_dependency_probes_run_concurrently(monkeypatch):
    import threading

    import health as health_module

    probe_results = {
        "check_database_connection": {"status": "ok", "database": {"status": "ok"}},
        "check_kafka_connectivity": {"status": "ok", "kafka": {"status": "ok"}},
        "check_redis_connectivity": {"status": "ok", "redis": {"status": "ok"}},
        "check_reconciliation_worker_health": {
            "status": "ok",
            "reconciliation": {"status": "ok"},
        },
        "check_queue_system_health": {"status": "unknown", "queue": {"status": "unknown"}},
        "check_background_worker_health": {"status": "unknown", "worker": {"status": "unknown"}},
        "check_scheduled_jobs_health": {
            "status": "unknown",
            "scheduled_jobs": {"status": "unknown"},
        },
        "check_notification_service_health": {
            "status": "unknown",
            "notification": {"status": "unknown"},
        },
        "check_callback_processing_health": {
            "status": "unknown",
            "callback_processing": {"status": "unknown"},
        },
        "check_daraja_connectivity": {"status": "ok", "daraja": {"status": "ok"}},
        "check_kra_connectivity": {"status": "disabled", "kra": {"status": "disabled"}},
        "check_webhook_ingestion_configuration": {
            "status": "failed",
            "webhook_ingestion": {"status": "failed"},
        },
    }
    probes_started_together = threading.Barrier(len(probe_results), timeout=2)

    def make_probe(result):
        def probe():
            probes_started_together.wait()
            return result

        return probe

    for name, result in probe_results.items():
        monkeypatch.setattr(health_module, name, make_probe(result))
    monkeypatch.setattr(health_module, "RECONCILIATION_HEALTH_ENABLED", True)
    monkeypatch.setattr(health_module, "health_telemetry_snapshot", dict)

    payload = health_module.build_health_payload()

    assert payload["status"] == "degraded"
    assert payload["checks"]["database"]["status"] == "ok"
    assert payload["checks"]["webhook_ingestion"]["status"] == "failed"


def test_health_telemetry_reports_only_metrics_with_observed_samples(monkeypatch):
    import metrics

    monkeypatch.setattr(metrics, "_telemetry", {
        "requests": 2,
        "errors": 1,
        "timeouts": 1,
        "request_latencies_ms": [10.0, 30.0],
        "db_queries": 2,
        "db_query_latencies_ms": [4.0, 12.0],
    })

    assert metrics.health_telemetry_snapshot() == {
        "request_p95_ms": 30.0,
        "error_rate": 0.5,
        "timeouts": 1.0,
        "db_query_p95_ms": 12.0,
    }


def test_reconciliation_health_requires_a_recent_worker_heartbeat(monkeypatch):
    import health as health_module

    class RedisClient:
        def get(self, key):
            assert key == health_module.RECONCILIATION_HEARTBEAT_KEY
            return "heartbeat"

    class RedisService:
        def __init__(self, value):
            self.value = value

        def client(self):
            return RedisClient() if self.value else EmptyRedisClient()

    class EmptyRedisClient:
        def get(self, _key):
            return None

    monkeypatch.setattr(health_module, "RECONCILIATION_HEALTH_ENABLED", True)
    monkeypatch.setattr(
        health_module,
        "_get_or_create_redis_client",
        lambda *_args, **_kwargs: RedisService(True),
    )

    assert health_module.check_reconciliation_worker_health() == {
        "status": "ok",
        "reconciliation": {"status": "ok"},
    }

    monkeypatch.setattr(
        health_module,
        "_get_or_create_redis_client",
        lambda *_args, **_kwargs: RedisService(False),
    )
    assert health_module.check_reconciliation_worker_health() == {
        "status": "failed",
        "reconciliation": {"status": "failed", "reason": "heartbeat_missing"},
    }


def test_reconciliation_health_is_unknown_when_no_heartbeat_is_configured(monkeypatch):
    import health as health_module

    monkeypatch.delenv("PESAGUARD_RECONCILIATION_HEALTH_ENABLED", raising=False)

    assert health_module.check_reconciliation_worker_health() == {
        "status": "unknown",
        "reconciliation": {"status": "unknown", "reason": "heartbeat_not_configured"},
    }


def test_missing_reconciliation_heartbeat_degrades_readiness(monkeypatch):
    import health as health_module

    monkeypatch.setattr(health_module, "check_database_connection", lambda: {
        "status": "ok",
        "database": {"status": "ok", "type": "postgresql"},
    })
    monkeypatch.setattr(health_module, "check_kafka_connectivity", lambda: {
        "status": "ok",
        "kafka": {"status": "ok"},
    })
    monkeypatch.setattr(health_module, "check_redis_connectivity", lambda: {
        "status": "ok",
        "redis": {"status": "ok"},
    })
    monkeypatch.setattr(health_module, "check_reconciliation_worker_health", lambda: {
        "status": "failed",
        "reconciliation": {"status": "failed", "reason": "heartbeat_missing"},
    })
    monkeypatch.setattr(health_module, "check_daraja_connectivity", lambda: {
        "status": "ok",
        "daraja": {"status": "ok"},
    })
    monkeypatch.setattr(health_module, "check_kra_connectivity", lambda: {
        "status": "disabled",
        "kra": {"status": "disabled"},
    })
    monkeypatch.setattr(health_module, "check_webhook_ingestion_configuration", lambda: {
        "status": "ok",
        "webhook_ingestion": {"status": "ok"},
    })
    monkeypatch.setattr(health_module, "RECONCILIATION_HEALTH_ENABLED", True)
    monkeypatch.setattr(health_module, "health_telemetry_snapshot", dict)

    payload = health_module.build_health_payload()

    assert payload["status"] == "degraded"
    assert payload["checks"]["reconciliation"]["status"] == "failed"


def test_queue_health_reports_redis_backlog_when_configured(monkeypatch):
    import sys
    from types import SimpleNamespace
    import health as health_module

    class Queue:
        def __init__(self, name, connection):
            self.name = name
            self.connection = connection

        @property
        def count(self):
            return {"transaction_events": 3, "webhooks": 2}[self.name]

    client = object()
    monkeypatch.setattr(health_module, "QUEUE_HEALTH_ENABLED", True)
    monkeypatch.setattr(
        health_module,
        "_get_or_create_redis_client",
        lambda *_args, **_kwargs: SimpleNamespace(client=lambda: client),
    )
    monkeypatch.setenv("PESAGUARD_HEALTH_RQ_QUEUES", "transaction_events,webhooks")
    monkeypatch.setitem(sys.modules, "rq", SimpleNamespace(Queue=Queue))

    result = health_module.check_queue_system_health()

    assert result == {
        "status": "ok",
        "queue": {"status": "ok", "backlog": 5},
    }


def test_queue_health_fails_when_redis_queue_probe_fails(monkeypatch):
    import health as health_module

    monkeypatch.setattr(health_module, "QUEUE_HEALTH_ENABLED", True)
    monkeypatch.setattr(
        health_module,
        "_get_or_create_redis_client",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(ConnectionError()),
    )

    result = health_module.check_queue_system_health()

    assert result["status"] == "failed"
    assert result["queue"]["status"] == "failed"


def test_worker_and_scheduled_job_health_use_runtime_heartbeats(monkeypatch):
    import health as health_module

    class RedisClient:
        def get(self, key):
            return b"running" if key.endswith(("rq", "scheduler")) else None

    monkeypatch.setattr(health_module, "WORKER_HEALTH_ENABLED", True)
    monkeypatch.setattr(
        health_module,
        "_get_or_create_redis_client",
        lambda *_args, **_kwargs: type("RedisService", (), {"client": lambda self: RedisClient()})(),
    )
    monkeypatch.setattr(health_module, "_rq_workers_available", lambda _client: True)

    assert health_module.check_background_worker_health()["status"] == "ok"
    assert health_module.check_scheduled_jobs_health()["status"] == "ok"


def test_worker_heartbeat_is_unknown_when_disabled_and_failed_when_missing(monkeypatch):
    import health as health_module

    monkeypatch.setattr(health_module, "WORKER_HEALTH_ENABLED", False)
    assert health_module.check_worker_heartbeat("communications")["status"] == "unknown"

    monkeypatch.setattr(health_module, "WORKER_HEALTH_ENABLED", True)

    class RedisClient:
        def get(self, _key):
            return None

    monkeypatch.setattr(
        health_module,
        "_get_or_create_redis_client",
        lambda *_args, **_kwargs: type("RedisService", (), {"client": lambda self: RedisClient()})(),
    )

    assert health_module.check_worker_heartbeat("communications") == {
        "status": "failed",
        "communications": {"status": "failed", "reason": "heartbeat_missing"},
    }


def test_callback_processing_health_probes_the_webhook_receiver(monkeypatch):
    import health as health_module

    class Response:
        status_code = 200

        @staticmethod
        def json():
            return {"status": "ok"}

    requested = []
    monkeypatch.setattr(
        health_module,
        "WEBHOOK_RECEIVER_HEALTH_URL",
        "http://webhook_receiver:5000/live",
    )
    monkeypatch.setattr(
        health_module.requests,
        "get",
        lambda url, **kwargs: requested.append((url, kwargs)) or Response(),
    )

    assert health_module.check_callback_processing_health() == {
        "status": "ok",
        "callback_processing": {"status": "ok"},
    }
    assert requested[0][0] == "http://webhook_receiver:5000/live"
    assert requested[0][1]["timeout"] == (1, 2)


def test_callback_processing_health_fails_when_receiver_is_unavailable(monkeypatch):
    import health as health_module

    monkeypatch.setattr(
        health_module,
        "WEBHOOK_RECEIVER_HEALTH_URL",
        "http://webhook_receiver:5000/live",
    )
    monkeypatch.setattr(
        health_module.requests,
        "get",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            health_module.requests.ConnectionError()
        ),
    )

    assert health_module.check_callback_processing_health() == {
        "status": "failed",
        "callback_processing": {"status": "failed"},
    }


def test_sanitized_health_checks_do_not_expose_diagnostics(monkeypatch):
    from pesaguard_backend_pipeline import fastapi_app

    monkeypatch.setattr(fastapi_app, "build_health_payload", lambda: {
        "status": "ok",
        "service": "pesaguard",
        "checks": {"database": {"status": "ok"}},
        "healthChecks": [{
            "id": "database",
            "name": "Database",
            "category": "Dependencies",
            "status": "operational",
            "source": "private-dsn",
            "description": "private connection details",
            "value": 12.5,
            "unit": "ms",
        }],
    })

    response = TestClient(fastapi_app.app).get("/health")

    assert response.status_code == 200
    check = response.json()["healthChecks"][0]
    assert check == {
        "id": "database",
        "name": "Database",
        "category": "Dependencies",
        "status": "operational",
        "value": 12.5,
        "unit": "ms",
    }
    assert b"private" not in response.content


def test_flask_health_endpoint_returns_the_same_health_check_contract(monkeypatch):
    import app as webhook_app

    monkeypatch.setattr(webhook_app, "build_health_payload", lambda: {
        "status": "ok",
        "service": "pesaguard",
        "checks": {"database": {"status": "ok"}},
        "healthChecks": [{
            "id": "queue-system-health",
            "name": "Queue system health",
            "category": "Dependencies",
            "status": "unknown",
            "description": "No worker signal is configured.",
        }],
    })

    response = webhook_app.app.test_client().get("/health")

    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    assert response.json["healthChecks"] == [{
        "id": "queue-system-health",
        "name": "Queue system health",
        "category": "Dependencies",
        "status": "unknown",
    }]


def test_kra_health_check_verifies_oauth_and_caches_result(monkeypatch):
    import health as health_module
    from integrations.kra.config import KraConfig

    expected_config = KraConfig(
        enabled=True,
        environment="sandbox",
        base_url="https://sbx.kra.go.ke",
        token_url="https://sbx.kra.go.ke/v1/token/generate?grant_type=client_credentials",
        pin_check_url="https://sbx.kra.go.ke/checker/v1/pinbypin",
        client_id="sandbox-client",
        client_secret="sandbox-secret",
    )
    token_requests = []

    class Provider:
        def __init__(self, config):
            assert config is expected_config

        def get_access_token(self):
            token_requests.append(True)
            return "sandbox-access-token"

    monkeypatch.setattr(health_module.KraConfig, "from_env", lambda: expected_config)
    monkeypatch.setattr(health_module, "KraPinCheckerProvider", Provider)
    monkeypatch.setattr(
        health_module,
        "_kra_check_cache",
        {"result": None, "checked_at": 0.0},
    )

    assert health_module.check_kra_connectivity() == {
        "status": "ok",
        "kra": {"status": "ok"},
    }
    assert health_module.check_kra_connectivity() == {
        "status": "ok",
        "kra": {"status": "ok"},
    }
    assert len(token_requests) == 1


def test_kra_health_check_reports_disabled_without_contacting_provider(monkeypatch):
    import health as health_module
    from integrations.kra.config import KraConfig

    config = KraConfig(enabled=False)

    def provider_must_not_be_created(*args, **kwargs):
        raise AssertionError("Disabled KRA must not contact the provider")

    monkeypatch.setattr(health_module.KraConfig, "from_env", lambda: config)
    monkeypatch.setattr(health_module, "KraPinCheckerProvider", provider_must_not_be_created)

    assert health_module.check_kra_connectivity() == {
        "status": "disabled",
        "kra": {"status": "disabled"},
    }


def test_kra_health_check_reports_oauth_failure_without_provider_details(monkeypatch):
    import health as health_module
    from integrations.kra.config import KraConfig

    expected_config = KraConfig(
        enabled=True,
        environment="sandbox",
        base_url="https://sbx.kra.go.ke",
        token_url="https://sbx.kra.go.ke/v1/token/generate?grant_type=client_credentials",
        pin_check_url="https://sbx.kra.go.ke/checker/v1/pinbypin",
        client_id="sandbox-client",
        client_secret="sandbox-secret",
    )

    class Provider:
        def __init__(self, config):
            assert config is expected_config

        def get_access_token(self):
            raise RuntimeError("private authentication details")

    monkeypatch.setattr(health_module.KraConfig, "from_env", lambda: expected_config)
    monkeypatch.setattr(health_module, "KraPinCheckerProvider", Provider)
    monkeypatch.setattr(
        health_module,
        "_kra_check_cache",
        {"result": None, "checked_at": 0.0},
    )

    result = health_module.check_kra_connectivity()

    assert result == {
        "status": "failed",
        "kra": {"status": "failed", "reason": "provider_unavailable"},
    }
    assert "private authentication details" not in str(result)


def test_health_degrades_when_enabled_kra_oauth_check_fails(monkeypatch):
    import health as health_module

    monkeypatch.setattr(health_module, "check_database_connection", lambda: {
        "status": "ok",
        "database": {"status": "ok"},
    })
    monkeypatch.setattr(health_module, "check_kafka_connectivity", lambda: {
        "status": "ok",
        "kafka": {"status": "ok"},
    })
    monkeypatch.setattr(health_module, "check_redis_connectivity", lambda: {
        "status": "ok",
        "redis": {"status": "ok"},
    })
    monkeypatch.setattr(health_module, "check_daraja_connectivity", lambda: {
        "status": "ok",
        "daraja": {"status": "ok"},
    })
    monkeypatch.setattr(health_module, "check_kra_connectivity", lambda: {
        "status": "failed",
        "kra": {"status": "failed", "error": "private provider detail"},
    })
    monkeypatch.setattr(health_module, "check_webhook_ingestion_configuration", lambda: {
        "status": "ok",
        "webhook_ingestion": {"status": "ok"},
    })

    payload = health_module.build_health_payload()

    assert payload["status"] == "degraded"
    assert payload["checks"]["kra"] == {
        "status": "failed",
        "error": "private provider detail",
    }
    assert health_module.sanitize_health_payload(payload)["checks"]["kra"] == {
        "status": "failed",
    }
