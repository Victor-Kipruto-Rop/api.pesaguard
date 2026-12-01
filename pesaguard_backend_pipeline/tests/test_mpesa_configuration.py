import importlib
import json
from urllib.error import HTTPError

import pytest
from action_audit import Base as AuditBase
from models import (
    Base,
    MpesaCallbackEndpoint,
    MpesaServiceConfiguration,
    Organization,
    PaymentProvider,
)
from mpesa_configuration import MpesaConfigurationError, MpesaConfigurationService
from mpesa_integration_service import MpesaIntegrationService, detect_mpesa_services
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker


def test_legacy_integration_import_uses_mpesa_integration_module():
    legacy = importlib.import_module("mpesa_integration_service")
    integration_module = importlib.import_module(
        "pesaguard.integrations.mpesa.integrations"
    )
    assert legacy.MpesaIntegrationService is integration_module.MpesaIntegrationService
    assert legacy.detect_mpesa_services is integration_module.detect_mpesa_services


def test_legacy_configuration_import_uses_mpesa_integration_module():
    legacy = importlib.import_module("mpesa_configuration")
    integration_module = importlib.import_module(
        "pesaguard.integrations.mpesa.configuration"
    )
    assert legacy.MpesaConfigurationService is integration_module.MpesaConfigurationService
    assert legacy.MpesaConfigurationError is integration_module.MpesaConfigurationError


@pytest.fixture
def mpesa_service(monkeypatch):
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with factory() as session:
        for tenant_id in ("tenant-a", "tenant-b"):
            session.add(Organization(
                id=f"org-{tenant_id[-1]}",
                tenant_id=tenant_id,
                name=f"Organization {tenant_id[-1]}",
                slug=f"organization-{tenant_id[-1]}",
            ))
        session.commit()
    monkeypatch.setenv(
        "MPESA_CREDENTIALS_ENCRYPTION_KEY",
        "11" * 32,
    )
    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY_VERSION", "1")
    monkeypatch.setenv("PESAGUARD_PUBLIC_API_BASE_URL", "https://api.pesaguard.co.ke")
    yield MpesaConfigurationService(factory), factory
    engine.dispose()


def _organization_id(tenant_id):
    return f"org-{tenant_id[-1]}"


def _save(service, tenant_id, actor_id, payload, **kwargs):
    return service.save(
        tenant_id,
        actor_id,
        payload,
        organization_id=_organization_id(tenant_id),
        **kwargs,
    )


def test_mpesa_secrets_are_encrypted_at_rest_and_round_trip(mpesa_service, monkeypatch):
    service, factory = mpesa_service
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    saved = _save(
        service,
        "tenant-a",
        "test-admin",
        {
            "account_type": "PAYBILL",
            "shortcode": "600001",
            "business_identifier_name": "PesaGuard Merchants",
            "environment": "sandbox",
            "consumer_key": "consumer-key-secret",
            "consumer_secret": "consumer-secret-secret",
            "passkey": "passkey-secret",
            "initiator_name": "PesaGuard Paybill",
            "auto_reconciliation": True,
            "register_callbacks": True,
        },
    )
    assert saved["isConfigured"] is True
    assert saved["consumerKeyLast4"] == "cret"
    assert saved["callbackUrls"]["c2bConfirmation"] == "https://api.pesaguard.co.ke/webhook/mpesa/sandbox/confirmation"
    assert saved["callbackUrls"]["c2bValidation"] == "https://api.pesaguard.co.ke/webhook/mpesa/sandbox/validation"
    assert "consumer-key-secret" not in str(saved)
    assert "consumer-secret-secret" not in str(saved)
    assert "passkey-secret" not in str(saved)
    assert saved["initiatorName"] == "PesaGuard Paybill"
    assert saved["businessName"] == "PesaGuard Merchants"
    assert saved["autoReconciliation"] is True

    with factory() as session:
        provider = session.query(PaymentProvider).filter_by(id=saved["id"]).one()
        stored = str(provider.credentials)
        assert "consumer-key-secret" not in stored
        assert "consumer-secret-secret" not in stored
        assert "passkey-secret" not in stored
        assert "AES-256-GCM" in stored

    with service.outbound_configuration("tenant-a", organization_id="org-a") as credentials:
        assert credentials["consumer_key"] == "consumer-key-secret"
        assert credentials["consumer_secret"] == "consumer-secret-secret"
        assert credentials["passkey"] == "passkey-secret"


def test_local_sandbox_credentials_use_matching_environment_and_tunnel_callbacks(
    mpesa_service,
    monkeypatch,
):
    service, _ = mpesa_service
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    monkeypatch.setenv("DARAJA_BASE_URL", "https://sandbox.safaricom.co.ke")
    monkeypatch.setenv("DARAJA_CONSUMER_KEY", "local-sandbox-key")
    monkeypatch.setenv("DARAJA_CONSUMER_SECRET", "local-sandbox-secret")
    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY", "21" * 32)
    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY_VERSION", "1")

    saved = _save(
        service,
        "tenant-a",
        "test-admin",
        {
            "account_type": "PAYBILL",
            "shortcode": "600001",
            "business_identifier_name": "Sandbox Merchants",
            "environment": "sandbox",
            "callback_url": "https://local-test.ngrok-free.app",
        },
        draft=True,
    )
    requests = []

    def fake_request(request, _timeout):
        requests.append(request)
        if "oauth/v1/generate" in request.full_url:
            return b'{"access_token":"sandbox-access-token"}'
        return b'{"ResponseCode":"0","ResponseDescription":"Success"}'

    service.request_url = fake_request
    result = service.test_connection(
        "tenant-a",
        "test-admin",
        environment="sandbox",
        account_type="PAYBILL",
        organization_id="org-a",
    )

    assert saved["environmentCredentialsAvailable"] is True
    assert saved["credentialsConfigured"]["consumerKey"] is False
    assert saved["callbackUrls"]["c2bConfirmation"] == (
        "https://local-test.ngrok-free.app/webhook/mpesa/sandbox/confirmation"
    )
    assert result["callbackUrls"]["c2bValidation"] == (
        "https://local-test.ngrok-free.app/webhook/mpesa/sandbox/validation"
    )
    assert all("sandbox.safaricom.co.ke" in request.full_url for request in requests)
    registration = next(request for request in requests if "registerurl" in request.full_url)
    registration_payload = json.loads(registration.data)
    assert registration_payload["ConfirmationURL"] == result["callbackUrls"]["c2bConfirmation"]
    assert registration_payload["ValidationURL"] == result["callbackUrls"]["c2bValidation"]
    assert "local-sandbox-key" not in str(result)
    assert "local-sandbox-secret" not in str(result)
    assert "sandbox-access-token" not in str(result)


def test_local_sandbox_requires_a_tunnel_instead_of_using_production_callbacks(
    mpesa_service,
    monkeypatch,
):
    service, _ = mpesa_service
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    monkeypatch.setenv("DARAJA_BASE_URL", "https://sandbox.safaricom.co.ke")
    monkeypatch.setenv("DARAJA_CONSUMER_KEY", "local-sandbox-key")
    monkeypatch.setenv("DARAJA_CONSUMER_SECRET", "local-sandbox-secret")
    monkeypatch.setenv(
        "PESAGUARD_PUBLIC_API_BASE_URL", "https://api.pesaguard.co.ke"
    )
    saved = _save(
        service,
        "tenant-a",
        "test-admin",
        {
            "account_type": "PAYBILL",
            "shortcode": "600001",
            "business_identifier_name": "Sandbox Merchants",
            "environment": "sandbox",
        },
        draft=True,
    )
    service.request_url = lambda *_: pytest.fail(
        "Sandbox requests must not register callbacks on the production API"
    )

    assert saved["callbackUrls"] == {}
    with pytest.raises(MpesaConfigurationError) as error:
        service.test_connection(
            "tenant-a",
            "test-admin",
            environment="sandbox",
            account_type="PAYBILL",
            organization_id="org-a",
        )
    assert error.value.code == "callback_url_not_configured"
    assert "local tunnel" in str(error.value)


def test_local_environment_credentials_do_not_mix_live_endpoint_with_sandbox(
    mpesa_service,
    monkeypatch,
):
    service, _ = mpesa_service
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    monkeypatch.setenv("DARAJA_BASE_URL", "https://api.safaricom.co.ke")
    monkeypatch.setenv("DARAJA_CONSUMER_KEY", "live-key")
    monkeypatch.setenv("DARAJA_CONSUMER_SECRET", "live-secret")
    assert service._local_sandbox_credentials() is None

    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    monkeypatch.setenv("DARAJA_SANDBOX_CONSUMER_KEY", "sandbox-key")
    monkeypatch.setenv("DARAJA_SANDBOX_CONSUMER_SECRET", "sandbox-secret")
    assert service._local_sandbox_credentials() is None


def test_sandbox_authentication_failure_has_safe_actionable_error(mpesa_service):
    service, _ = mpesa_service
    _save(
        service,
        "tenant-a",
        "test-admin",
        {
            "account_type": "PAYBILL",
            "shortcode": "600001",
            "business_identifier_name": "Test Merchants",
            "environment": "sandbox",
            "consumer_key": "do-not-log-consumer-key",
            "consumer_secret": "do-not-log-consumer-secret",
        },
    )

    def rejected_authentication(request, _timeout):
        assert "sandbox.safaricom.co.ke" in request.full_url
        raise HTTPError(request.full_url, 401, "provider response must not escape", {}, None)

    service.request_url = rejected_authentication
    with pytest.raises(MpesaConfigurationError) as error:
        service.test_connection(
            "tenant-a",
            "test-admin",
            environment="sandbox",
            account_type="PAYBILL",
            organization_id="org-a",
        )

    assert error.value.code == "daraja_credentials_rejected"
    assert "Sandbox" in str(error.value)
    assert "do-not-log-consumer-key" not in str(error.value)
    assert "do-not-log-consumer-secret" not in str(error.value)
    assert "provider response must not escape" not in str(error.value)


def test_callback_registration_failure_guides_to_public_tunnel_without_provider_details(mpesa_service):
    service, _ = mpesa_service
    _save(
        service,
        "tenant-a",
        "test-admin",
        {
            "account_type": "PAYBILL",
            "shortcode": "600001",
            "business_identifier_name": "Test Merchants",
            "environment": "sandbox",
            "consumer_key": "consumer-key",
            "consumer_secret": "consumer-secret",
        },
    )

    def rejected_registration(request, _timeout):
        if "oauth/v1/generate" in request.full_url:
            return b'{"access_token":"do-not-return-token"}'
        raise HTTPError(request.full_url, 400, "provider callback details", {}, None)

    service.request_url = rejected_registration
    with pytest.raises(MpesaConfigurationError) as error:
        service.test_connection(
            "tenant-a",
            "test-admin",
            environment="sandbox",
            account_type="PAYBILL",
            organization_id="org-a",
        )

    assert error.value.code == "c2b_callback_registration_failed"
    assert "public HTTPS tunnel" in str(error.value)
    assert "provider callback details" not in str(error.value)
    assert "do-not-return-token" not in str(error.value)


def test_callback_base_rejects_local_http_and_private_addresses(mpesa_service):
    service, _ = mpesa_service
    for callback_base in ("http://localhost:5000", "https://127.0.0.1:5000"):
        with pytest.raises(MpesaConfigurationError) as error:
            service._callback_urls("sandbox", callback_base)
        assert error.value.code == "callback_url_not_configured"


def test_mpesa_configuration_is_tenant_isolated(mpesa_service):
    service, _ = mpesa_service
    saved = _save(
        service,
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
    assert service.get("tenant-b", organization_id="org-b")["isConfigured"] is False
    with pytest.raises(LookupError):
        with service.outbound_configuration("tenant-b", organization_id="org-b"):
            pass


def test_mpesa_configuration_is_organization_scoped_within_a_tenant(mpesa_service):
    service, _ = mpesa_service
    _save(
        service,
        "tenant-a",
        "test-admin",
        {
            "account_type": "PAYBILL",
            "shortcode": "600001",
            "environment": "sandbox",
            "consumer_key": "org-a-key",
            "consumer_secret": "org-a-secret",
            "passkey": "org-a-passkey",
        },
    )

    assert service.get(
        "tenant-a", "PAYBILL", "sandbox", organization_id="org-b"
    )["isConfigured"] is False
    with pytest.raises(LookupError), service.outbound_configuration(
        "tenant-a", "PAYBILL", "sandbox", organization_id="org-b"
    ):
        pass


def test_mpesa_service_detection_is_tenant_scoped_and_operation_callbacks_are_configured(mpesa_service):
    configuration, factory = mpesa_service
    saved = _save(
        configuration,
        "tenant-a",
        "test-admin",
        {
            "account_type": "PAYBILL",
            "shortcode": "600001",
            "business_identifier_name": "Test Merchants",
            "environment": "sandbox",
            "consumer_key": "test-key",
            "consumer_secret": "test-secret",
            "passkey": "test-passkey",
        },
        draft=True,
    )
    integrations = MpesaIntegrationService(factory, configuration)
    integration = integrations.sync_provider(
        "tenant-a",
        saved["id"],
        actor_id="test-admin",
        organization_id="org-a",
        submitted_profile={
            "use_cases": [
                "online_payments",
                "receive_payments",
                "supplier_payouts",
                "business_transfers",
                "payment_reversals",
            ]
        },
    )

    assert integration is not None
    services = {service["code"]: service for service in integration["services"]}
    assert services["C2B"]["requirementStatus"] == "DETECTED"
    assert services["STK_PUSH"]["requirementStatus"] == "DETECTED"
    assert services["STK_PUSH"]["enabled"] is False
    assert len(services["STK_PUSH"]["callbacks"]) == 1
    for service_code in ("B2C", "B2B", "REVERSAL"):
        assert services[service_code]["requirementStatus"] == "DETECTED"
        assert services[service_code]["enabled"] is False
        assert {callback["type"] for callback in services[service_code]["callbacks"]} == {
            "result",
            "timeout",
        }
        assert all(
            callback["url"].startswith(
                f"https://api.pesaguard.co.ke/webhook/mpesa/sandbox/{service_code.lower()}/"
            )
            for callback in services[service_code]["callbacks"]
        )
    assert len(services["C2B"]["callbacks"]) == 2
    assert integrations.get("tenant-b", integration["id"], organization_id="org-b") is None
    with pytest.raises(MpesaConfigurationError) as verification_error:
        integrations.start_verification(
            "tenant-a",
            integration["id"],
            "test-admin",
            service_code="STK_PUSH",
            organization_id="org-a",
        )
    assert verification_error.value.code == "service_authorization_requires_review"
    with pytest.raises(MpesaConfigurationError) as enable_error:
        integrations.set_service_enabled(
            "tenant-a",
            integration["id"],
            "STK_PUSH",
            True,
            "test-admin",
            organization_id="org-a",
        )
    assert enable_error.value.code == "service_not_verified"
    verification_id = integrations.start_verification(
        "tenant-a", integration["id"], "test-admin", organization_id="org-a"
    )
    history = integrations.verification_history(
        "tenant-a", integration["id"], organization_id="org-a"
    )
    assert history[0]["id"] == verification_id
    assert history[0]["status"] == "QUEUED"

    with factory() as session:
        session.query(MpesaServiceConfiguration).filter_by(
            tenant_id="tenant-a",
            integration_id=integration["id"],
        ).delete()
        session.query(MpesaCallbackEndpoint).filter_by(
            tenant_id="tenant-a",
            integration_id=integration["id"],
        ).delete()
        session.commit()

    restored = integrations.get("tenant-a", integration["id"], organization_id="org-a")
    assert restored is not None
    restored_services = {service["code"]: service for service in restored["services"]}
    assert restored_services["STK_PUSH"]["requirementStatus"] == "DETECTED"
    assert len(restored_services["STK_PUSH"]["callbacks"]) == 1


def test_failed_verification_is_persisted_for_configuration_status(mpesa_service):
    configuration, factory = mpesa_service
    saved = _save(
        configuration,
        "tenant-a",
        "test-admin",
        {
            "account_type": "PAYBILL",
            "shortcode": "600001",
            "business_identifier_name": "Test Merchants",
            "environment": "sandbox",
            "consumer_key": "test-key",
            "consumer_secret": "test-secret",
        },
        draft=True,
    )
    integrations = MpesaIntegrationService(factory, configuration)
    integration = integrations.sync_provider(
        "tenant-a",
        saved["id"],
        actor_id="test-admin",
        organization_id="org-a",
        submitted_profile={"use_cases": ["receive_payments"]},
    )
    verification_id = integrations.start_verification(
        "tenant-a",
        integration["id"],
        "test-admin",
        organization_id="org-a",
    )

    integrations.fail_queued_verification(
        "tenant-a",
        verification_id,
        "daraja_credentials_rejected",
        organization_id="org-a",
    )

    failed = configuration.get(
        "tenant-a", "PAYBILL", "sandbox", organization_id="org-a"
    )
    refreshed = integrations.get(
        "tenant-a", integration["id"], organization_id="org-a"
    )
    c2b = next(item for item in refreshed["services"] if item["code"] == "C2B")
    assert failed["status"] == "verification_failed"
    assert c2b["verificationStatus"] == "FAILED"
    assert c2b["enabled"] is False


@pytest.mark.parametrize(
    ("use_case", "service_code"),
    [
        ("receive_payments", "C2B"),
        ("online_payments", "STK_PUSH"),
        ("supplier_payouts", "B2C"),
        ("business_transfers", "B2B"),
        ("payment_reversals", "REVERSAL"),
    ],
)
def test_declared_business_use_cases_map_to_mapped_mpesa_services(use_case, service_code):
    detected = detect_mpesa_services(
        industry="",
        organization_type="",
        use_cases=[use_case],
    )
    assert detected[service_code]["detected"] is True


def test_paybill_and_till_configurations_are_independent_within_a_tenant(mpesa_service):
    service, _ = mpesa_service
    paybill = _save(
        service,
        "tenant-a",
        "test-admin",
        {
            "account_type": "PAYBILL",
            "shortcode": "600001",
            "environment": "sandbox",
            "consumer_key": "paybill-key",
            "consumer_secret": "paybill-secret",
            "passkey": "paybill-passkey",
        },
        draft=True,
    )
    till = _save(
        service,
        "tenant-a",
        "test-admin",
        {
            "account_type": "BUY_GOODS",
            "shortcode": "123456",
            "environment": "production",
            "consumer_key": "till-key",
            "consumer_secret": "till-secret",
            "passkey": "till-passkey",
        },
        draft=True,
    )

    assert paybill["id"] != till["id"]
    assert service.get("tenant-a", "PAYBILL", organization_id="org-a")["shortcode"] == "600001"
    assert service.get("tenant-a", "BUY_GOODS", organization_id="org-a")["shortcode"] == "123456"
    assert service.get("tenant-b", "BUY_GOODS", organization_id="org-b")["accountType"] == "BUY_GOODS"
    assert service.get("tenant-b", "PAYBILL", organization_id="org-b")["isConfigured"] is False
    with service.outbound_configuration("tenant-a", "PAYBILL", organization_id="org-a") as credentials:
        assert credentials["shortcode"] == "600001"
    with service.outbound_configuration("tenant-a", "BUY_GOODS", organization_id="org-a") as credentials:
        assert credentials["shortcode"] == "123456"


@pytest.mark.parametrize(
    ("environment", "expected_host"),
    [
        ("sandbox", "sandbox.safaricom.co.ke"),
        ("production", "api.safaricom.co.ke"),
    ],
)
@pytest.mark.parametrize(
    ("account_type", "shortcode"),
    [
        ("PAYBILL", "600001"),
        ("BUY_GOODS", "123456"),
    ],
)
def test_mpesa_connection_test_uses_saved_environment_and_registers_callbacks(
    monkeypatch,
    mpesa_service,
    environment,
    expected_host,
    account_type,
    shortcode,
):
    service, _ = mpesa_service
    saved = _save(
        service,
        "tenant-a",
        "test-admin",
        {
            "account_type": account_type,
            "shortcode": shortcode,
            "business_identifier_name": "Test Merchants",
            "environment": environment,
            "consumer_key": "key-a",
            "consumer_secret": "secret-a",
            "passkey": "pass-a",
            **(
                {"callback_url": "https://api.pesaguard.co.ke"}
                if environment == "sandbox"
                else {}
            ),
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
    result = service.test_connection(
        "tenant-a",
        "test-admin",
        environment=environment,
        account_type=account_type,
        organization_id="org-a",
    )
    assert result["status"] == "pending_callback"
    assert result["environment"] == environment
    assert result["callbackUrls"]["c2bConfirmation"].endswith("/confirmation")
    assert any(expected_host in request.full_url for request in seen)
    assert any("/mpesa/c2b/v2/registerurl" in request.full_url for request in seen)
    registration_request = next(request for request in seen if "/mpesa/c2b/v2/registerurl" in request.full_url)
    assert json.loads(registration_request.data)["ShortCode"] == shortcode
    assert result["callbackUrls"]["c2bConfirmation"] == (
        f"https://api.pesaguard.co.ke/webhook/mpesa/{environment}/confirmation"
    )
    assert service.mark_callback_received_for_tenant(
        "tenant-a",
        shortcode,
        environment,
        organization_id="org-a",
    ) is True
    assert service.get("tenant-a", account_type, organization_id="org-a")["callbackStatus"] == "received"


@pytest.mark.parametrize(
    ("saved_environment", "requested_environment"),
    [
        ("sandbox", "production"),
        ("production", "sandbox"),
    ],
)
def test_mpesa_connection_test_rejects_environment_mismatch_without_network_call(
    mpesa_service,
    saved_environment,
    requested_environment,
):
    service, _ = mpesa_service
    _save(
        service,
        "tenant-a",
        "test-admin",
        {
            "account_type": "PAYBILL",
            "shortcode": "600001",
            "business_identifier_name": "Test Merchants",
            "environment": saved_environment,
            "consumer_key": "key-a",
            "consumer_secret": "secret-a",
            "passkey": "pass-a",
        },
    )
    service.request_url = lambda *_: pytest.fail("environment mismatch must not make an outbound request")

    with pytest.raises(MpesaConfigurationError) as error:
        service.test_connection(
            "tenant-a",
            "test-admin",
            environment=requested_environment,
            organization_id="org-a",
        )

    assert error.value.code == "environment_mismatch"
    assert error.value.status_code == 409
