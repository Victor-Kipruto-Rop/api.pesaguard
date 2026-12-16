"""Test redis caching for duplicate check lookup."""
import sys
import os
import pytest
import tempfile
import importlib
sys.path.insert(0, os.path.dirname(__file__))

@pytest.fixture()
def webhook_client(monkeypatch):
    with tempfile.TemporaryDirectory() as tmpdir:
        # Set test DB BEFORE importing app
        monkeypatch.setenv("DATABASE_URL", f"sqlite:///{os.path.join(tmpdir, 'pesaguard_test.db')}")
        monkeypatch.setenv("DARAJA_ALLOWED_IPS", "127.0.0.1")
        monkeypatch.setenv("DARAJA_SHARED_SECRET", "test-secret")
        monkeypatch.setenv("TENANT_ID", "tenant-test")

        # Import and reload app with test DB
        import app
        app = importlib.reload(app)
        app.app.config.update(TESTING=True)
        
        # Initialize test DB
        from models import Base
        import app_2
        app_2 = importlib.reload(app_2)
        Base.metadata.create_all(app_2.primary_engine)
        from models import MpesaIntegration, MpesaServiceConfiguration, Organization, PaymentProvider

        app.event_store._ensure_ready()
        with app.event_store.Session() as session:
            session.add(Organization(
                id="org-tenant-test",
                tenant_id="tenant-test",
                name="Tenant Test",
                slug="tenant-test",
            ))
            session.add(PaymentProvider(
                id="provider-tenant-test-123456",
                tenant_id="tenant-test",
                organization_id="org-tenant-test",
                name="M-Pesa",
                provider_type="mpesa",
                status="active",
                connection_status="connected",
                account_configuration={"shortcode": "123456"},
                credentials={},
                api_configuration={},
                provider_metadata={},
                supported_currencies=["KES"],
                capabilities=["c2b"],
                webhook_configuration={},
                health_details={},
            ))
            session.add(MpesaIntegration(
                id="redis-c2b", tenant_id="tenant-test", organization_id="org-tenant-test",
                provider_id="provider-tenant-test-123456", account_type="PAYBILL",
                environment="sandbox", shortcode="123456",
            ))
            session.add(MpesaServiceConfiguration(
                id="redis-c2b-service", tenant_id="tenant-test", organization_id="org-tenant-test",
                integration_id="redis-c2b", service_code="C2B", enabled=True,
                operational_status="ENABLED", authorization_status="VERIFIED", verification_status="VERIFIED",
            ))
            session.commit()
        
        try:
            with app.app.test_client() as client:
                yield client
        finally:
            # SQLite keeps file handles open on Windows; release every engine
            # created by this fixture before TemporaryDirectory cleanup.
            for engine in (
                getattr(getattr(app, "event_store", None), "engine", None),
                getattr(app_2, "engine", None),
                getattr(app_2, "primary_engine", None),
                getattr(getattr(getattr(app_2, "batch_import_service", None), "ingestion_service", None), "event_store", None),
            ):
                try:
                    if engine is not None and hasattr(engine, "dispose"):
                        engine.dispose()
                except Exception:
                    pass
            nested_store = getattr(getattr(getattr(app_2, "batch_import_service", None), "ingestion_service", None), "event_store", None)
            if nested_store is not None and hasattr(nested_store, "engine") and nested_store.engine is not None:
                nested_store.engine.dispose()

def test_redis_cache_warmed_after_durable_callback_processing(webhook_client, monkeypatch):
    """Cache transaction identities only after the worker persists them."""
    # Mock redis connection
    class FakeRedis:
        def __init__(self, *args, **kwargs):
            self.store = {}
        def get(self, key):
            return self.store.get(key)
        def setex(self, key, ttl, val):
            self.store[key] = val
        def set(self, key, val, ex=None):
            self.store[key] = val

        def pipeline(self):
            return self

        def execute(self):
            return []

    fake_redis_instance = FakeRedis()
    import redis
    monkeypatch.setattr(redis, "from_url", lambda *args, **kwargs: fake_redis_instance)


    payload = {
        "TransactionType": "Pay Bill",
        "TransID": "REDIS-123",
        "TransTime": "20240101120000",
        "TransAmount": "10",
        "BusinessShortCode": "123456",
        "MSISDN": "254700000000",
        "Provider": "mpesa",
        "Currency": "KES",
        "BillRefNumber": "redis-test-ref",
        "schema_version": "1.0",
    }

    # First request
    r1 = webhook_client.post(
        "/webhook/mpesa/confirmation",
        json=payload,
        headers={"X-Daraja-Shared-Secret": "test-secret"}
    )
    assert r1.status_code == 200

    import app as webhook_app

    drain_result = webhook_app.mpesa_callback_inbox.drain(limit=10)
    assert drain_result["processed"] == 1
    assert "processed_trans_id:REDIS-123" in fake_redis_instance.store

    r2 = webhook_client.post(
        "/webhook/mpesa/confirmation",
        json=payload,
        headers={"X-Daraja-Shared-Secret": "test-secret"}
    )
    assert r2.status_code == 200
    assert "duplicate callback ignored" in r2.json["ResultDesc"].lower()
