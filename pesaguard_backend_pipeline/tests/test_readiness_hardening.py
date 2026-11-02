import builtins
import importlib
import os
import subprocess
import sys
import tempfile
import types
from pathlib import Path

import pytest

from auth_rbac import AuthRBAC


@pytest.fixture()
def webhook_client(monkeypatch):
    with tempfile.TemporaryDirectory() as tmpdir:
        monkeypatch.setenv("DATABASE_URL", f"sqlite:///{os.path.join(tmpdir, 'pesaguard_test.db')}")
        monkeypatch.setenv("DARAJA_ALLOWED_IPS", "127.0.0.1")
        monkeypatch.setenv("DARAJA_SHARED_SECRET", "test-secret")
        monkeypatch.setenv("DARAJA_WEBHOOK_SIGNING_SECRET", "test-signing-secret")
        monkeypatch.setenv("TENANT_ID", "tenant-a")
        monkeypatch.setenv("DARAJA_BUSINESS_SHORT_CODE", "123456")
        monkeypatch.setenv("PESAGUARD_WEBHOOK_MAX_BODY_BYTES", "256")
        import app as webhook_app

        webhook_app = importlib.reload(webhook_app)
        webhook_app.app.config.update(TESTING=True)
        with webhook_app.app.test_client() as client:
            yield client
        try:
            webhook_app.event_store.engine.dispose()
        except Exception:
            pass


@pytest.fixture()
def dashboard_client(monkeypatch):
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "dashboard_test.db")
        monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_path}")
        monkeypatch.setenv("PESAGUARD_API_AUTH_REQUIRED", "1")
        import app_2

        app_2 = importlib.reload(app_2)
        app_2.Base.metadata.create_all(app_2.engine)
        from auth_rbac import _RevocationBase
        _RevocationBase.metadata.create_all(app_2.primary_engine)
        session = app_2.SessionLocal()
        try:
            session.add_all([
                app_2.UserAccount(
                    id="ops-1",
                    tenant_id="tenant-a",
                    username="ops",
                    roles=["operator"],
                    permissions=[],
                    status="active",
                    authorization_version=1,
                ),
                app_2.UserAccount(
                    id="ops-tenant-a",
                    tenant_id="tenant-a",
                    username="ops-tenant-a",
                    roles=["operator"],
                    permissions=[],
                    status="active",
                    authorization_version=1,
                ),
            ])
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()
        app_2.app.config.update(TESTING=False)
        with app_2.app.test_client() as client:
            yield client, app_2


def test_webhook_rejects_oversized_payload_and_bad_source(webhook_client):
    response = webhook_client.post(
        "/webhook/mpesa/confirmation",
        data=b"{" + b"a" * 300 + b"}",
        content_type="application/json",
    )
    assert response.status_code == 413

    response = webhook_client.post(
        "/webhook/mpesa/confirmation",
        json={"TransactionType": "Pay Bill", "TransID": "abc", "TransTime": "20240101120000", "TransAmount": "10", "BusinessShortCode": "123456", "MSISDN": "254700000000"},
        headers={"X-Daraja-Shared-Secret": "wrong-secret"},
    )
    assert response.status_code == 403


def test_dashboard_api_requires_valid_bearer_token(dashboard_client):
    client, _ = dashboard_client

    unauthorized = client.get("/discrepancies")
    assert unauthorized.status_code == 401

    token = AuthRBAC.generate_token(
        user_id="ops-1",
        username="ops",
        tenant_id="tenant-a",
        roles=["operator"],
    )
    authorized = client.get("/discrepancies", headers={"Authorization": f"Bearer {token}"})
    assert authorized.status_code == 200


def test_dashboard_scopes_results_to_the_authenticated_tenant(dashboard_client):
    client, app_module = dashboard_client

    session = app_module.SessionLocal(read_only=False)
    try:
        session.add_all([
            app_module.Discrepancy(
                id="tenant-a-1",
                trans_id="tenant-a-1",
                tenant_id="tenant-a",
                anomaly_type="missing_payment",
                status="needs_review",
                severity="critical",
                details="tenant a mismatch",
                resolved=False,
            ),
            app_module.Discrepancy(
                id="tenant-b-1",
                trans_id="tenant-b-1",
                tenant_id="tenant-b",
                anomaly_type="duplicate",
                status="needs_review",
                severity="warning",
                details="tenant b mismatch",
                resolved=False,
            ),
        ])
        session.commit()
    finally:
        session.close()

    token = AuthRBAC.generate_token(
        user_id="ops-tenant-a",
        username="ops",
        tenant_id="tenant-a",
        roles=["operator"],
    )
    response = client.get("/discrepancies", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200
    payload = response.get_json()
    assert all(item["tenant_id"] == "tenant-a" for item in payload["items"])


def test_webhook_accepts_valid_source_and_replays_are_ignored(webhook_client):
    import hashlib
    import hmac
    import json

    payload = {
        "TransactionType": "Pay Bill",
        "TransID": "abc-123",
        "TransTime": "20240101120000",
        "TransAmount": "10",
        "BusinessShortCode": "123456",
        "MSISDN": "254700000000",
    }

    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    signature = hmac.new(b"test-signing-secret", body, hashlib.sha256).hexdigest()
    headers = {
        "X-Daraja-Shared-Secret": "test-secret",
        "X-Daraja-Signature": signature,
    }
    first_response = webhook_client.post(
        "/webhook/mpesa/confirmation",
        data=body,
        content_type="application/json",
        headers=headers,
    )
    assert first_response.status_code == 200

    duplicate_response = webhook_client.post(
        "/webhook/mpesa/confirmation",
        data=body,
        content_type="application/json",
        headers=headers,
    )
    assert duplicate_response.status_code == 200
    assert "duplicate ignored" in duplicate_response.get_json()["ResultDesc"].lower()


@pytest.mark.parametrize(
    ("signature", "expected_status"),
    [
        ("valid", 200),
        ("invalid", 403),
    ],
)
def test_webhook_verifies_daraja_signature(
    webhook_client, monkeypatch, signature, expected_status
):
    import json

    from shared.daraja.validator import compute_hmac

    monkeypatch.setenv("DARAJA_WEBHOOK_SIGNING_SECRET", "consumer-secret")
    payload = {
        "TransactionType": "Pay Bill",
        "TransID": f"signature-{signature}",
        "TransTime": "20240101120000",
        "TransAmount": "10",
        "BusinessShortCode": "123456",
        "MSISDN": "254700000000",
    }
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    daraja_signature = (
        compute_hmac("consumer-secret", body).hex()
        if signature == "valid"
        else "00" * 32
    )

    response = webhook_client.post(
        "/webhook/mpesa/confirmation",
        data=body,
        content_type="application/json",
        headers={
            "X-Daraja-Shared-Secret": "test-secret",
            "X-Daraja-Signature": daraja_signature,
        },
    )

    assert response.status_code == expected_status


def test_webhook_health_redacts_dependency_diagnostics(webhook_client, monkeypatch):
    import app as webhook_app

    monkeypatch.setattr(webhook_app, "build_health_payload", lambda: {
        "status": "degraded",
        "service": "pesaguard",
        "checks": {
            "database": {"status": "ok"},
            "redis": {"status": "failed", "error": "private redis connection detail"},
        },
    })

    response = webhook_client.get("/health")
    assert response.status_code == 503
    assert response.json["checks"] == {
        "database": {"status": "ok"},
        "redis": {"status": "failed"},
    }
    assert b"private redis connection detail" not in response.data


def test_dashboard_health_returns_ok_when_services_available(dashboard_client, monkeypatch):
    client, dashboard_app = dashboard_client
    monkeypatch.setattr(dashboard_app, "build_health_payload", lambda: {
        "status": "ok",
        "service": "pesaguard",
        "checks": {
            "database": {"status": "ok", "dsn": "postgres://private"},
        },
    })

    response = client.get("/health")
    assert response.status_code == 200
    assert response.json["checks"] == {"database": {"status": "ok"}}
    assert b"private" not in response.data


def test_auth_requires_explicit_jwt_secret_even_with_dev_fallback_flag():
    environment = os.environ.copy()
    environment.pop("JWT_SECRET_KEY", None)
    environment["PESAGUARD_ALLOW_INSECURE_DEV_SECRET"] = "1"
    environment["PYTHON_DOTENV_DISABLED"] = "1"
    backend_root = Path(__file__).resolve().parents[1]

    result = subprocess.run(
        [sys.executable, "-c", "import auth_rbac"],
        cwd=backend_root,
        env=environment,
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )

    assert result.returncode != 0
    assert "JWT_SECRET_KEY environment variable is required" in result.stderr


def test_public_status_is_sanitized_and_allows_public_and_status_sites(dashboard_client, monkeypatch):
    client, dashboard_app = dashboard_client
    monkeypatch.delenv("PESAGUARD_CORS_ALLOWED_ORIGINS", raising=False)
    import health as health_module
    import public_status

    monkeypatch.setattr(health_module, "check_database_connection", lambda: {
        "status": "ok",
        "database": {"status": "ok"},
    })
    monkeypatch.setattr(health_module, "check_kafka_connectivity", lambda: {
        "status": "failed",
        "kafka": {"status": "failed", "error": "private broker detail"},
    })
    monkeypatch.setattr(health_module, "check_redis_connectivity", lambda: {
        "status": "ok",
        "redis": {"status": "ok"},
    })
    monkeypatch.setattr(health_module, "check_daraja_connectivity", lambda: {
        "status": "degraded",
        "daraja": {"status": "degraded", "reason": "private provider detail"},
    })
    monkeypatch.setattr(health_module, "check_webhook_ingestion_configuration", lambda: {
        "status": "ok",
        "webhook_ingestion": {"status": "ok", "missing_configuration": []},
    })
    monkeypatch.setattr(public_status, "_site_services", lambda: [
        {"id": "public-website", "name": "Public Website", "status": "operational"},
        {"id": "tenant-dashboard", "name": "Tenant Dashboard", "status": "operational"},
        {"id": "developer-platform", "name": "Developer Platform", "status": "operational"},
        {"id": "documentation", "name": "Documentation", "status": "operational"},
        {"id": "developer-api", "name": "Developer API", "status": "operational"},
    ])
    monkeypatch.setattr(dashboard_app, "build_health_payload", health_module.build_health_payload)

    for origin in (
        "https://pesaguard.co.ke",
        "https://status.pesaguard.victorkipruto.com",
        "https://public.pesaguard.victorkipruto.com",
    ):
        response = client.get("/public/status", headers={"Origin": origin})

        assert response.status_code == 503
        assert response.headers["Access-Control-Allow-Origin"] == origin
        assert response.headers["Cache-Control"] == "no-store"
        assert "private broker detail" not in response.get_data(as_text=True)
        assert "private provider detail" not in response.get_data(as_text=True)
    payload = response.get_json()

    assert payload["verified"] is False
    assert payload["overall"]["status"] == "degraded"
    assert payload["generatedAt"].endswith("Z")
    assert {service["id"]: service["status"] for service in payload["services"]} == {
        "public-website": "operational",
        "tenant-dashboard": "operational",
        "developer-platform": "operational",
        "documentation": "operational",
        "core-api": "degraded",
        "developer-api": "operational",
        "authentication-access": "unknown",
        "organization-onboarding": "unknown",
        "transaction-ingestion": "operational",
        "transaction-processing": "unknown",
        "reconciliation": "unknown",
        "risk-fraud": "unknown",
        "reports-exports": "unknown",
        "webhooks": "unknown",
        "notifications-email": "unknown",
        "background-processing": "unknown",
        "api-performance": "unknown",
        "database": "operational",
        "daraja": "degraded",
    }


def test_webhook_readiness_requires_signature_source_auth_and_tenant(monkeypatch):
    import health as health_module
    import tenant_registry

    monkeypatch.setattr(tenant_registry, "is_active_tenant", lambda tenant_id: True)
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
    monkeypatch.setattr(health_module, "KAFKA_REQUIRED_FOR_OK", False)
    monkeypatch.setattr(health_module, "REDIS_REQUIRED_FOR_OK", False)

    for name in (
        "DARAJA_WEBHOOK_SIGNING_SECRET",
        "DARAJA_SHARED_SECRET",
        "DARAJA_ALLOWED_IPS",
        "TENANT_ID",
    ):
        monkeypatch.delenv(name, raising=False)

    unconfigured = health_module.check_webhook_ingestion_configuration()

    assert unconfigured["webhook_ingestion"] == {
        "status": "failed",
        "missing_configuration": [
            "webhook_signing_secret",
            "webhook_source_authentication",
            "tenant_context",
        ],
    }
    assert health_module.build_health_payload()["status"] == "degraded"

    monkeypatch.setenv("DARAJA_WEBHOOK_SIGNING_SECRET", "test-signing-secret")
    monkeypatch.setenv("DARAJA_ALLOWED_IPS", "127.0.0.1")
    monkeypatch.setenv("TENANT_ID", "tenant-a")

    configured = health_module.check_webhook_ingestion_configuration()

    assert configured["webhook_ingestion"] == {
        "status": "ok",
        "missing_configuration": [],
    }
    assert "test-signing-secret" not in str(configured)
    assert health_module.build_health_payload()["status"] == "ok"


def test_webhook_readiness_does_not_treat_runtime_default_as_tenant_context(monkeypatch):
    import health as health_module
    import tenant_registry

    monkeypatch.setattr(tenant_registry, "is_active_tenant", lambda tenant_id: True)
    monkeypatch.setenv("DARAJA_WEBHOOK_SIGNING_SECRET", "test-signing-secret")
    monkeypatch.setenv("DARAJA_ALLOWED_IPS", "127.0.0.1")
    monkeypatch.setenv("TENANT_ID", "default")
    monkeypatch.setenv("PESAGUARD_WEBHOOK_TENANT_ID", "")

    unconfigured = health_module.check_webhook_ingestion_configuration()

    assert unconfigured["webhook_ingestion"] == {
        "status": "failed",
        "missing_configuration": ["tenant_context"],
    }

    monkeypatch.setenv("PESAGUARD_WEBHOOK_TENANT_ID", "tenant-a")
    configured = health_module.check_webhook_ingestion_configuration()

    assert configured["webhook_ingestion"] == {
        "status": "ok",
        "missing_configuration": [],
    }


def test_webhook_readiness_rejects_unregistered_tenant(monkeypatch):
    import health as health_module
    import tenant_registry

    monkeypatch.setenv("DARAJA_WEBHOOK_SIGNING_SECRET", "test-signing-secret")
    monkeypatch.setenv("DARAJA_ALLOWED_IPS", "127.0.0.1")
    monkeypatch.setenv("PESAGUARD_WEBHOOK_TENANT_ID", "unregistered-tenant")
    monkeypatch.setattr(
        tenant_registry,
        "is_active_tenant",
        lambda tenant_id: False,
        raising=False,
    )

    result = health_module.check_webhook_ingestion_configuration()

    assert result["webhook_ingestion"] == {
        "status": "failed",
        "missing_configuration": ["tenant_context"],
    }


def test_webhook_readiness_fails_closed_when_tenant_registry_is_unavailable(monkeypatch):
    import health as health_module
    import tenant_registry

    monkeypatch.setenv("DARAJA_WEBHOOK_SIGNING_SECRET", "test-signing-secret")
    monkeypatch.setenv("DARAJA_ALLOWED_IPS", "127.0.0.1")
    monkeypatch.setenv("PESAGUARD_WEBHOOK_TENANT_ID", "tenant-a")

    def unavailable_registry(tenant_id):
        raise RuntimeError("registry credentials unavailable")

    monkeypatch.setattr(tenant_registry, "is_active_tenant", unavailable_registry)

    result = health_module.check_webhook_ingestion_configuration()

    assert result["webhook_ingestion"] == {
        "status": "failed",
        "missing_configuration": ["tenant_registry"],
    }


def test_public_status_cors_preflight_accepts_public_and_status_sites(dashboard_client, monkeypatch):
    client, _ = dashboard_client
    monkeypatch.delenv("PESAGUARD_CORS_ALLOWED_ORIGINS", raising=False)

    for origin in (
        "https://pesaguard.co.ke",
        "https://status.pesaguard.victorkipruto.com",
        "https://public.pesaguard.victorkipruto.com",
    ):
        for endpoint, method in (
            ("/public/status", "GET"),
            ("/public/status/subscriptions", "POST"),
        ):
            response = client.options(
                endpoint,
                headers={
                    "Origin": origin,
                    "Access-Control-Request-Method": method,
                    "Access-Control-Request-Headers": "content-type",
                },
            )

            assert response.status_code == 200
            assert response.headers["Access-Control-Allow-Origin"] == origin
            assert "POST" in response.headers["Access-Control-Allow-Methods"]
            assert "Content-Type" in response.headers["Access-Control-Allow-Headers"]


def test_check_kafka_connectivity_returns_failed_when_kafka_dependency_is_missing(monkeypatch):
    monkeypatch.setitem(sys.modules, "kafka", types.ModuleType("kafka"))
    import health as health_module
    importlib.reload(health_module)

    result = health_module.check_kafka_connectivity()
    assert result["status"] == "failed"
    assert result["kafka"]["status"] == "failed"
    assert "kafka-python not installed" in result["kafka"]["error"]


def test_check_kafka_connectivity_returns_failed_when_connection_fails(monkeypatch):
    class FakeProducer:
        def __init__(self, *args, **kwargs):
            pass

        def bootstrap_connected(self):
            return False

        def close(self, timeout=None):
            pass

    kafka_module = types.ModuleType("kafka")
    kafka_module.KafkaProducer = FakeProducer
    monkeypatch.setitem(sys.modules, "kafka", kafka_module)
    import health as health_module
    importlib.reload(health_module)

    result = health_module.check_kafka_connectivity()
    assert result["status"] == "failed"
    assert result["kafka"]["status"] == "failed"
    assert "unable to connect to Kafka brokers" in result["kafka"]["error"]


def test_check_redis_connectivity_returns_failed_when_dependency_is_missing(monkeypatch):
    original_import = builtins.__import__

    def fake_import(name, globals=None, locals=None, fromlist=(), level=0):
        if name == "redis":
            raise ImportError("redis package not installed")
        return original_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    import health as health_module
    importlib.reload(health_module)

    result = health_module.check_redis_connectivity()
    assert result["status"] == "failed"
    assert result["redis"]["status"] == "failed"
    assert "redis package not installed" in result["redis"]["error"]


def test_check_redis_connectivity_returns_failed_when_ping_fails(monkeypatch):
    class FakeClient:
        def ping(self):
            raise ConnectionError("unable to reach redis")

    fake_redis = types.ModuleType("redis")
    fake_redis.from_url = staticmethod(lambda *args, **kwargs: FakeClient())
    monkeypatch.setitem(sys.modules, "redis", fake_redis)
    import health as health_module
    importlib.reload(health_module)

    result = health_module.check_redis_connectivity()
    assert result["status"] == "failed"
    assert result["redis"]["status"] == "failed"
    assert "unable to reach redis" in result["redis"]["error"].lower()


def test_enqueue_transaction_event_returns_failed_when_rq_dependency_is_missing(monkeypatch):
    original_import = builtins.__import__

    def fake_import(name, globals=None, locals=None, fromlist=(), level=0):
        if name in ("redis", "rq"):
            raise ImportError("required package not installed")
        return original_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    import background_tasks as background_tasks_module
    importlib.reload(background_tasks_module)

    result = background_tasks_module.enqueue_transaction_event("mpesa.transactions.raw", {"TransID": "abc"})
    assert result["status"] == "failed"
    assert "rq or redis package not installed" in result["error"]


def test_enqueue_transaction_event_queues_job_when_redis_available(monkeypatch):
    class FakeJob:
        id = "fake-job-id"

    class FakeQueue:
        def __init__(self, *args, **kwargs):
            pass

        def enqueue(self, fn, topic, payload, job_timeout=None):
            assert topic == "mpesa.transactions.raw"
            assert payload["TransID"] == "abc"
            return FakeJob()

    class FakeConnection:
        def __init__(self, redis_conn):
            self.redis_conn = redis_conn

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_val, exc_tb):
            return False

    class FakeRedisClient:
        pass

    fake_redis = types.ModuleType("redis")
    fake_redis.from_url = staticmethod(lambda *args, **kwargs: FakeRedisClient())
    fake_rq = types.ModuleType("rq")
    fake_rq.Queue = FakeQueue
    fake_rq.Connection = FakeConnection

    monkeypatch.setitem(sys.modules, "redis", fake_redis)
    monkeypatch.setitem(sys.modules, "rq", fake_rq)
    import background_tasks as background_tasks_module
    importlib.reload(background_tasks_module)

    result = background_tasks_module.enqueue_transaction_event("mpesa.transactions.raw", {"TransID": "abc"})
    assert result["status"] == "queued"
    assert result["job_id"] == "fake-job-id"
    assert result["queue"] == "transaction_events"


def test_check_database_connection_returns_failed_for_invalid_database_path(monkeypatch):
    with tempfile.TemporaryDirectory() as tmpdir:
        invalid_dir = os.path.join(tmpdir, "missing")
        bad_db_url = f"sqlite:////{invalid_dir}/pesaguard.db"
        monkeypatch.setenv("DATABASE_URL", bad_db_url)
        import health as health_module
        importlib.reload(health_module)

        result = health_module.check_database_connection()
        assert result["status"] == "failed"
        assert result["database"]["status"] == "failed"
        assert "unable to open database file" in result["database"]["error"] or "unable to open database file" in result["database"]["error"].lower()
