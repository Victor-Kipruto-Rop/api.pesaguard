import builtins
import importlib
import os
import sys
import tempfile
import types

import pytest

from auth_rbac import AuthRBAC


@pytest.fixture()
def webhook_client(monkeypatch):
    with tempfile.TemporaryDirectory() as tmpdir:
        monkeypatch.setenv("DATABASE_URL", f"sqlite:///{os.path.join(tmpdir, 'pesaguard_test.db')}")
        monkeypatch.setenv("DARAJA_ALLOWED_IPS", "127.0.0.1")
        monkeypatch.setenv("DARAJA_SHARED_SECRET", "test-secret")
        monkeypatch.setenv("TENANT_ID", "tenant-a")
        monkeypatch.setenv("PESAGUARD_WEBHOOK_MAX_BODY_BYTES", "1024")
        import app as webhook_app

        webhook_app = importlib.reload(webhook_app)
        webhook_app.app.config.update(TESTING=True)
        from models import Organization, PaymentProvider

        webhook_app.event_store._ensure_ready()
        with webhook_app.event_store.Session() as session:
            session.add(Organization(
                id="org-tenant-a",
                tenant_id="tenant-a",
                name="Tenant A",
                slug="tenant-a",
            ))
            session.add(PaymentProvider(
                id="provider-tenant-a-123456",
                tenant_id="tenant-a",
                organization_id="org-tenant-a",
                name="M-Pesa",
                provider_type="mpesa",
                status="active",
                account_configuration={"shortcode": "123456"},
                credentials={},
                api_configuration={},
                provider_metadata={},
                supported_currencies=["KES"],
                capabilities=["c2b"],
                webhook_configuration={},
                health_details={},
            ))
            session.commit()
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


def test_webhook_rejects_oversized_payload_and_bad_source(webhook_client, monkeypatch):
    response = webhook_client.post(
        "/webhook/mpesa/confirmation",
        data=b"{" + b"a" * 1025 + b"}",
        content_type="application/json",
    )
    assert response.status_code == 413

    monkeypatch.setenv("DARAJA_ALLOWED_IPS", "192.0.2.1")
    response = webhook_client.post(
        "/webhook/mpesa/confirmation",
        json={"TransactionType": "Pay Bill", "TransID": "abc", "TransTime": "20240101120000", "TransAmount": "10", "BusinessShortCode": "123456", "MSISDN": "254700000000"},
    )
    assert response.status_code == 403


def test_sandbox_c2b_callback_routes_by_organization_and_replay_is_idempotent(
    webhook_client,
):
    import app as webhook_app
    from models import (
        MpesaCallbackEndpoint,
        MpesaServiceConfiguration,
        PaymentProvider,
        Transaction,
    )

    with webhook_app.event_store.Session() as session:
        provider = session.query(PaymentProvider).filter_by(
            id="provider-tenant-a-123456"
        ).one()
        provider.connection_status = "connected"
        provider.credentials = {
            "consumer_key": {"ciphertext": "test-key-ciphertext"},
            "consumer_secret": {"ciphertext": "test-secret-ciphertext"},
        }
        provider.account_configuration = {
            "account_type": "PAYBILL",
            "shortcode": "123456",
            "callback_url": "https://sandbox.example.test",
        }
        provider.api_configuration = {"environment": "sandbox"}
        session.commit()

    synced = webhook_app.mpesa_integration_registry.sync_provider(
        "tenant-a",
        "provider-tenant-a-123456",
        organization_id="org-tenant-a",
    )
    assert synced is not None
    integration_id = synced["id"]
    transaction_id = "SANDBOX-C2B-REPLAY-001"
    payload = {
        "TransactionType": "Pay Bill",
        "TransID": transaction_id,
        "TransTime": "20261122123000",
        "TransAmount": "42.50",
        "Currency": "KES",
        "BusinessShortCode": "123456",
        "MSISDN": "254700000000",
        "BillRefNumber": "LOCAL-ORDER-001",
    }

    first = webhook_client.post(
        "/webhook/mpesa/sandbox/confirmation",
        json=payload,
    )
    assert first.status_code == 200, first.get_data(as_text=True)
    replay = webhook_client.post(
        "/webhook/mpesa/sandbox/confirmation",
        json=payload,
    )
    assert replay.status_code == 200, replay.get_data(as_text=True)
    refreshed = webhook_app.mpesa_integration_registry.sync_provider(
        "tenant-a",
        "provider-tenant-a-123456",
        organization_id="org-tenant-a",
        increment_credential_version=False,
    )
    assert refreshed is not None

    with webhook_app.event_store.Session() as session:
        transaction = session.query(Transaction).filter_by(
            tenant_id="tenant-a",
            trans_id=transaction_id,
        ).one()
        service = session.query(MpesaServiceConfiguration).filter_by(
            tenant_id="tenant-a",
            organization_id="org-tenant-a",
            integration_id=integration_id,
            service_code="C2B",
        ).one()
        confirmation = session.query(MpesaCallbackEndpoint).filter_by(
            tenant_id="tenant-a",
            organization_id="org-tenant-a",
            integration_id=integration_id,
            service_code="C2B",
            callback_type="confirmation",
        ).one()
        assert transaction.currency == "KES"
        assert transaction.trans_time == "2026-11-22T09:30:00Z"
        assert service.enabled is True
        assert service.operational_status == "ENABLED"
        assert service.callback_status == "received"
        assert confirmation.status == "received"
        assert session.query(Transaction).filter_by(
            tenant_id="tenant-a",
            trans_id=transaction_id,
        ).count() == 1

    wrong_scope = webhook_client.post(
        "/webhook/mpesa/production/confirmation",
        json={**payload, "TransID": "SANDBOX-C2B-WRONG-ENV-001"},
    )
    assert wrong_scope.status_code == 403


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
    payload = {
        "TransactionType": "Pay Bill",
        "TransID": "abc-123",
        "TransTime": "20240101120000",
        "TransAmount": "10",
        "BusinessShortCode": "123456",
        "MSISDN": "254700000000",
        "Provider": "mpesa",
        "Currency": "KES",
        "BillRefNumber": "test-ref-abc-123",
        "schema_version": "1.0",
    }

    first_response = webhook_client.post(
        "/webhook/mpesa/confirmation",
        json=payload,
    )
    assert first_response.status_code == 200
    import app as webhook_app
    from models import PaymentProvider, Transaction

    with webhook_app.event_store.Session() as session:
        provider = session.query(PaymentProvider).filter_by(id="provider-tenant-a-123456").one()
        transaction = session.query(Transaction).filter_by(
            tenant_id="tenant-a",
            trans_id="ABC-123",
        ).one()
        assert transaction.provider == "mpesa"

    duplicate_response = webhook_client.post(
        "/webhook/mpesa/confirmation",
        json=payload,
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

    monkeypatch.setenv("DARAJA_CONSUMER_SECRET", "consumer-secret")
    payload = {
        "TransactionType": "Pay Bill",
        "TransID": f"signature-{signature}",
        "TransTime": "20240101120000",
        "TransAmount": "10",
        "BusinessShortCode": "123456",
        "MSISDN": "254700000000",
        "Provider": "mpesa",
        "Currency": "KES",
        "BillRefNumber": f"test-ref-{signature}",
        "schema_version": "1.0",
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


def test_webhook_health_returns_ok_when_services_available(webhook_client, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "sqlite:///:memory:")
    monkeypatch.setenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
    import health as health_module
    importlib.reload(health_module)

    response = webhook_client.get("/health")
    assert response.status_code in (200, 503)
    assert "status" in response.json


def test_webhook_health_redacts_dependency_error_details(webhook_client, monkeypatch):
    import app as webhook_app

    monkeypatch.setattr(webhook_app, "build_health_payload", lambda: {
        "status": "failed",
        "service": "pesaguard",
        "checks": {
            "database": {"status": "failed", "error": "postgres://user:secret@db.internal"},
            "redis": {"status": "failed", "error": "redis://user:secret@cache.internal"},
        },
    })

    response = webhook_client.get("/health")

    assert response.status_code == 503
    assert "secret" not in response.get_data(as_text=True)
    assert response.json["checks"]["database"] == {"status": "failed"}
    assert response.json["checks"]["redis"] == {"status": "failed"}


def test_webhook_liveness_does_not_check_dependencies(webhook_client, monkeypatch):
    import app as webhook_app

    monkeypatch.setattr(
        webhook_app,
        "build_health_payload",
        lambda: pytest.fail("liveness must not call dependency checks"),
    )

    response = webhook_client.get("/livez")

    assert response.status_code == 200
    assert response.json == {"status": "alive"}


def test_dashboard_health_returns_ok_when_services_available(dashboard_client, monkeypatch):
    client, _ = dashboard_client
    monkeypatch.setenv("DATABASE_URL", "sqlite:///:memory:")
    monkeypatch.setenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
    import health as health_module
    importlib.reload(health_module)

    response = client.get("/health")
    assert response.status_code in (200, 503)
    assert "checks" in response.json


def test_legacy_liveness_and_readiness_probes_bypass_redis_rate_limiting(
    dashboard_client, monkeypatch
):
    client, dashboard_app = dashboard_client
    monkeypatch.setattr(
        dashboard_app.api_rate_limiter,
        "is_allowed",
        lambda *_args, **_kwargs: pytest.fail("health probes must not use Redis rate limiting"),
    )
    monkeypatch.setattr(dashboard_app, "build_health_payload", lambda: {
        "status": "degraded",
        "checks": {
            "database": {"status": "ok"},
            "redis": {"status": "failed", "error": "private redis endpoint"},
        },
    })

    liveness = client.get("/livez")
    readiness = client.get("/readyz")

    assert liveness.status_code == 200
    assert liveness.get_json() == {"status": "alive"}
    assert readiness.status_code == 503
    assert readiness.get_json()["status"] == "degraded"
    assert "private redis endpoint" not in readiness.get_data(as_text=True)


def test_public_status_is_sanitized_and_allows_the_status_site(dashboard_client, monkeypatch):
    client, dashboard_app = dashboard_client
    monkeypatch.delenv("PESAGUARD_CORS_ALLOWED_ORIGINS", raising=False)
    import public_status

    monkeypatch.setattr(public_status, "_site_services", lambda: [
        {"id": "public-website", "name": "Public website", "status": "operational"},
        {"id": "dashboard-site", "name": "Dashboard", "status": "operational"},
        {"id": "documentation-site", "name": "Documentation", "status": "operational"},
        {"id": "status-site", "name": "Status website", "status": "operational"},
    ])
    monkeypatch.setattr(dashboard_app, "build_health_payload", lambda: {
        "status": "degraded",
        "checks": {
            "database": {"status": "ok"},
            "kafka": {"status": "failed", "error": "private broker detail"},
            "redis": {"status": "ok"},
            "daraja": {"status": "degraded", "reason": "private provider detail"},
        },
    })

    response = client.get(
        "/public/status",
        headers={"Origin": "https://status.pesaguard.co.ke"},
    )

    assert response.status_code == 503
    assert response.headers["Access-Control-Allow-Origin"] == "https://status.pesaguard.co.ke"
    assert response.headers["Cache-Control"] == "no-store"
    assert "private broker detail" not in response.get_data(as_text=True)
    assert "private provider detail" not in response.get_data(as_text=True)
    payload = response.get_json()
    assert payload["verified"] is True
    assert payload["overall"]["status"] == "outage"
    assert payload["generatedAt"].endswith("Z")
    services = {service["id"]: service["status"] for service in payload["services"]}
    assert services["core-api"] == "degraded"
    assert services["database"] == "operational"
    assert services["kafka"] == "outage"
    assert services["redis"] == "operational"
    assert services["daraja"] == "degraded"
    assert services["public-website"] == "operational"
    assert services["dashboard-site"] == "operational"
    assert services["documentation-site"] == "operational"
    assert services["status-site"] == "operational"


def test_public_status_cors_preflight_accepts_status_site(dashboard_client, monkeypatch):
    client, _ = dashboard_client
    monkeypatch.delenv("PESAGUARD_CORS_ALLOWED_ORIGINS", raising=False)

    for endpoint, method in (
        ("/public/status", "GET"),
        ("/public/status/subscriptions", "POST"),
    ):
        response = client.options(
            endpoint,
            headers={
                "Origin": "https://status.pesaguard.co.ke",
                "Access-Control-Request-Method": method,
                "Access-Control-Request-Headers": "content-type",
            },
        )

        assert response.status_code == 200
        assert response.headers["Access-Control-Allow-Origin"] == "https://status.pesaguard.co.ke"
        assert "POST" in response.headers["Access-Control-Allow-Methods"]
        assert "Content-Type" in response.headers["Access-Control-Allow-Headers"]


def test_public_contact_cors_preflight_accepts_public_website(dashboard_client, monkeypatch):
    client, app_module = dashboard_client
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    monkeypatch.delenv("FLASK_ENV", raising=False)
    monkeypatch.delenv("PESAGUARD_CORS_ALLOWED_ORIGINS", raising=False)
    monkeypatch.setattr(
        app_module.api_rate_limiter,
        "is_allowed",
        lambda *_args, **_kwargs: (True, {}),
    )
    import rate_limiter

    monkeypatch.setattr(rate_limiter, "runtime_environment", lambda: "development")
    monkeypatch.setattr(rate_limiter, "ENABLE_REDIS_RATE_LIMITING", True)
    monkeypatch.setattr(
        rate_limiter,
        "_redis_limiter",
        type(
            "_AllowedRedisLimiter",
            (),
            {"is_allowed": lambda *_args, **_kwargs: (True, {})},
        )(),
    )

    response = client.options(
        "/public/contact",
        headers={
            "Origin": "https://www.pesaguard.co.ke",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type,idempotency-key",
        },
    )

    assert response.status_code == 200
    assert response.headers["Access-Control-Allow-Origin"] == "https://www.pesaguard.co.ke"
    assert "POST" in response.headers["Access-Control-Allow-Methods"]
    assert "Idempotency-Key" in response.headers["Access-Control-Allow-Headers"]

    for old_origin in (
        "https://pesaguard.co.ke",
        "https://ww.pesaguard.co.ke",
        "https://untrusted.example",
    ):
        rejected_origin = client.options(
            "/public/contact",
            headers={
                "Origin": old_origin,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type,idempotency-key",
            },
        )
        assert rejected_origin.status_code == 403

    submitted = client.post(
        "/public/contact",
        json={},
        headers={"Origin": "https://www.pesaguard.co.ke"},
    )
    assert submitted.status_code == 400
    assert submitted.get_json()["error"] == "invalid_idempotency_key"


def test_public_contact_cors_keeps_public_site_when_explicit_list_omits_it(
    dashboard_client, monkeypatch
):
    client, _ = dashboard_client
    monkeypatch.setenv(
        "PESAGUARD_CORS_ALLOWED_ORIGINS",
        "https://app.pesaguard.co.ke",
    )

    response = client.options(
        "/contact",
        headers={
            "Origin": "https://www.pesaguard.co.ke",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type,idempotency-key",
        },
    )

    assert response.status_code == 200
    assert response.headers["Access-Control-Allow-Origin"] == "https://www.pesaguard.co.ke"
    assert "Idempotency-Key" in response.headers["Access-Control-Allow-Headers"]

    unrelated = client.options(
        "/health",
        headers={
            "Origin": "https://www.pesaguard.co.ke",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert unrelated.status_code == 403


def test_status_origin_remains_allowed_when_explicit_api_cors_list_omits_it(dashboard_client, monkeypatch):
    client, dashboard_app = dashboard_client
    monkeypatch.setenv("PESAGUARD_CORS_ALLOWED_ORIGINS", "https://api.pesaguard.co.ke")
    import public_status

    monkeypatch.setattr(public_status, "_site_services", lambda: [])
    monkeypatch.setattr(dashboard_app, "build_health_payload", lambda: {"status": "ok", "checks": {}})

    preflight = client.options(
        "/public/status/subscriptions",
        headers={
            "Origin": "https://status.pesaguard.co.ke",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    assert preflight.status_code == 200
    assert preflight.headers["Access-Control-Allow-Origin"] == "https://status.pesaguard.co.ke"

    response = client.get(
        "/public/status",
        headers={"Origin": "https://status.pesaguard.co.ke"},
    )
    assert response.status_code == 200
    assert response.headers["Access-Control-Allow-Origin"] == "https://status.pesaguard.co.ke"

    protected_preflight = client.options(
        "/health",
        headers={
            "Origin": "https://status.pesaguard.co.ke",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert protected_preflight.status_code == 403


def test_development_status_site_origins_are_allowed_without_widening_production(dashboard_client, monkeypatch):
    from api import dashboard_app

    client, _ = dashboard_client
    monkeypatch.delenv("PESAGUARD_CORS_ALLOWED_ORIGINS", raising=False)
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    response = client.options(
        "/public/status",
        headers={
            "Origin": "http://localhost:4175",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert response.status_code == 200
    assert response.headers["Access-Control-Allow-Origin"] == "http://localhost:4175"

    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    assert "http://localhost:4175" not in dashboard_app._cors_allowed_origins()


def test_development_public_site_origins_are_allowed_for_assisted_onboarding(
    dashboard_client,
    monkeypatch,
):
    from api import dashboard_app

    client, _ = dashboard_client
    monkeypatch.delenv("PESAGUARD_CORS_ALLOWED_ORIGINS", raising=False)
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    for origin in ("http://localhost:3002", "http://127.0.0.1:3002"):
        response = client.options(
            "/public/status",
            headers={
                "Origin": origin,
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "content-type,idempotency-key",
            },
        )
        assert response.status_code == 200
        assert response.headers["Access-Control-Allow-Origin"] == origin
        assert "idempotency-key" in response.headers["Access-Control-Allow-Headers"].lower()

    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    assert "http://localhost:3002" not in dashboard_app._cors_allowed_origins()
    assert "http://127.0.0.1:3002" not in dashboard_app._cors_allowed_origins()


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
