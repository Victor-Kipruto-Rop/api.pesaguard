import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from action_audit import Base as AuditBase
from models import Base, PaymentProvider
from mpesa_configuration import MpesaConfigurationService


@pytest.fixture
def mpesa_service(monkeypatch):
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setenv(
        "MPESA_CREDENTIALS_ENCRYPTION_KEY",
        "11" * 32,
    )
    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY_VERSION", "1")
    monkeypatch.setenv("PESAGUARD_PUBLIC_API_BASE_URL", "https://api.pesaguard.co.ke")
    yield MpesaConfigurationService(factory), factory
    engine.dispose()


def test_mpesa_secrets_are_encrypted_at_rest_and_round_trip(mpesa_service):
    service, factory = mpesa_service
    saved = service.save(
        "tenant-a",
        "test-admin",
        {
            "account_type": "PAYBILL",
            "shortcode": "600001",
            "environment": "sandbox",
            "consumer_key": "consumer-key-secret",
            "consumer_secret": "consumer-secret-secret",
            "passkey": "passkey-secret",
            "register_callbacks": True,
        },
    )
    assert saved["isConfigured"] is True
    assert saved["consumerKeyLast4"] == "cret"
    assert "consumer-key-secret" not in str(saved)
    assert "consumer-secret-secret" not in str(saved)
    assert "passkey-secret" not in str(saved)

    with factory() as session:
        provider = session.query(PaymentProvider).filter_by(id=saved["id"]).one()
        stored = str(provider.credentials)
        assert "consumer-key-secret" not in stored
        assert "consumer-secret-secret" not in stored
        assert "passkey-secret" not in stored
        assert "AES-256-GCM" in stored

    with service.outbound_configuration("tenant-a") as credentials:
        assert credentials["consumer_key"] == "consumer-key-secret"
        assert credentials["consumer_secret"] == "consumer-secret-secret"
        assert credentials["passkey"] == "passkey-secret"


def test_mpesa_configuration_is_tenant_isolated(mpesa_service):
    service, _ = mpesa_service
    saved = service.save(
        "tenant-a",
        "test-admin",
        {
            "account_type": "BUY_GOODS",
            "shortcode": "123456",
            "environment": "production",
            "consumer_key": "key-a",
            "consumer_secret": "secret-a",
            "passkey": "pass-a",
            "register_callbacks": True,
        },
    )
    assert saved["accountType"] == "BUY_GOODS"
    assert service.get("tenant-b")["isConfigured"] is False
    with pytest.raises(LookupError):
        with service.outbound_configuration("tenant-b"):
            pass


def test_mpesa_connection_test_uses_selected_environment_and_registers_callbacks(monkeypatch, mpesa_service):
    service, _ = mpesa_service
    saved = service.save(
        "tenant-a",
        "test-admin",
        {
            "account_type": "PAYBILL",
            "shortcode": "600001",
            "environment": "sandbox",
            "consumer_key": "key-a",
            "consumer_secret": "secret-a",
            "passkey": "pass-a",
            "register_callbacks": True,
        },
    )

    seen = []

    def fake_request(request, timeout):
        seen.append(request)
        if "oauth/v1/generate" in request.full_url:
            return b'{"access_token":"sandbox-token"}'
        return b'{"ResponseCode":"0","ResponseDescription":"success"}'

    service.request_url = fake_request
    result = service.test_connection("tenant-a", "test-admin", environment="production")
    assert result["status"] == "pending_callback"
    assert result["environment"] == "production"
    assert any("api.safaricom.co.ke" in request.full_url for request in seen)
    assert any("/mpesa/c2b/v2/registerurl" in request.full_url for request in seen)
