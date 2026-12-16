import base64
import importlib
import json
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlsplit
from urllib.error import HTTPError

import pytest
from action_audit import Base as AuditBase
from models import (
    Base,
    MpesaCallbackEndpoint,
    MpesaCallbackInboxEvent,
    MpesaServiceConfiguration,
    Organization,
    PaymentProvider,
    Transaction,
    UserAccount,
)
from mpesa_configuration import MpesaConfigurationError, MpesaConfigurationService
from mpesa_integration_service import MpesaIntegrationService, detect_mpesa_services
from pesaguard_backend_pipeline.communications.models import (
    CommunicationNotification,
    CommunicationOutboxEntry,
)
from sqlalchemy import create_engine
from sqlalchemy.exc import OperationalError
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
    monkeypatch.setenv("PESAGUARD_AUDIT_SIGNING_KEY", base64.b64encode(bytes(32)).decode())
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
    assert saved["isConfigured"] is False
    assert saved["credentialsConfigured"]["consumerKey"] is True
    assert saved["credentialsConfigured"]["consumerSecret"] is True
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
        assert "passkey" not in credentials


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
    assert registration_payload["ConfirmationURL"].split("?", 1)[0] == result["callbackUrls"]["c2bConfirmation"]
    assert registration_payload["ValidationURL"].split("?", 1)[0] == result["callbackUrls"]["c2bValidation"]
    callback_token = parse_qs(urlsplit(registration_payload["ConfirmationURL"]).query)["token"][0]
    assert len(callback_token) >= 32
    assert callback_token == parse_qs(urlsplit(registration_payload["ValidationURL"]).query)["token"][0]
    assert callback_token not in str(result)
    assert "local-sandbox-key" not in str(result)
    assert "local-sandbox-secret" not in str(result)
    assert "sandbox-access-token" not in str(result)


def test_mpesa_save_and_connection_queue_catalog_emails_for_verified_actor(mpesa_service):
    service, factory = mpesa_service
    with factory() as session:
        session.add(
            UserAccount(
                id="test-admin",
                tenant_id="tenant-a",
                username="Integration admin",
                email="ADMIN@EXAMPLE.COM",
                attributes={"email_verified": True},
            )
        )
        session.commit()

    saved = _save(
        service,
        "tenant-a",
        "test-admin",
        {
            "account_type": "PAYBILL",
            "shortcode": "600001",
            "business_identifier_name": "Sandbox Merchants",
            "environment": "sandbox",
            "consumer_key": "consumer-key-secret",
            "consumer_secret": "consumer-secret-secret",
            "callback_url": "https://local-test.ngrok-free.app",
        },
    )
    with factory() as session:
        saved_email = session.query(CommunicationNotification).one()
        assert saved_email.template_id == "email.catalog.mpesa_configuration_saved"
        assert saved_email.recipient == "admin@example.com"
        assert "****01" in saved_email.metadata_json["text"]
        assert "consumer-key-secret" not in saved_email.metadata_json["text"]
        assert "consumer-secret-secret" not in saved_email.metadata_json["text"]

    def fake_request(request, _timeout):
        if "oauth/v1/generate" in request.full_url:
            return b'{"access_token":"sandbox-access-token"}'
        return b'{"ResponseCode":"0","ResponseDescription":"Success"}'

    service.request_url = fake_request
    service.test_connection(
        "tenant-a",
        "test-admin",
        environment="sandbox",
        account_type="PAYBILL",
        organization_id="org-a",
    )
    service.test_connection(
        "tenant-a",
        "test-admin",
        environment="sandbox",
        account_type="PAYBILL",
        organization_id="org-a",
    )
    with factory() as session:
        notifications = session.query(CommunicationNotification).order_by(
            CommunicationNotification.template_id,
        ).all()
        assert [item.template_id for item in notifications] == [
            "email.catalog.mpesa_configuration_saved",
            "email.catalog.mpesa_connection_established",
        ]
        assert all(item.status == "queued" for item in notifications)
        assert session.query(CommunicationOutboxEntry).count() == 2
    assert saved["isConfigured"] is False


def test_mpesa_recovery_callback_queues_one_catalog_email_to_verified_integration_owner(
    mpesa_service,
):
    service, factory = mpesa_service
    with factory() as session:
        session.add(UserAccount(
            id="test-admin",
            tenant_id="tenant-a",
            username="Integration admin",
            email="ADMIN@EXAMPLE.COM",
            attributes={"email_verified": True},
        ))
        session.commit()

    saved = _save(
        service,
        "tenant-a",
        "test-admin",
        {
            "account_type": "PAYBILL",
            "shortcode": "600001",
            "business_identifier_name": "Sandbox Merchants",
            "environment": "sandbox",
            "consumer_key": "consumer-key-secret",
            "consumer_secret": "consumer-secret-secret",
            "callback_url": "https://local-test.ngrok-free.app",
        },
    )
    MpesaIntegrationService(service.session_factory, service).sync_provider(
        "tenant-a",
        saved["id"],
        actor_id="test-admin",
        organization_id="org-a",
        submitted_profile={"use_cases": ["receive_payments"]},
    )

    def fake_request(request, _timeout):
        if "oauth/v1/generate" in request.full_url:
            return b'{"access_token":"sandbox-access-token"}'
        return b'{"ResponseCode":"0","ResponseDescription":"Success"}'

    service.request_url = fake_request
    service.test_connection(
        "tenant-a",
        "test-admin",
        environment="sandbox",
        account_type="PAYBILL",
        organization_id="org-a",
    )
    assert service.mark_callback_received_for_tenant(
        "tenant-a",
        "600001",
        "sandbox",
        organization_id="org-a",
    )
    with factory() as session:
        assert (
            session.query(CommunicationNotification)
            .filter_by(
                template_id="email.catalog.mpesa_connection_recovered",
            )
            .count()
            == 0
        )

    with factory() as session:
        provider = session.query(PaymentProvider).filter_by(id=saved["id"]).one()
        provider.health_details = {
            "callback_status": "registered",
            "connection_test_status": "failed",
            "degraded_since": (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat(),
        }
        session.commit()

    assert service.mark_callback_received_for_tenant(
        "tenant-a",
        "600001",
        "sandbox",
        organization_id="org-a",
    )
    assert service.mark_callback_received_for_tenant(
        "tenant-a",
        "600001",
        "sandbox",
        organization_id="org-a",
    )

    with factory() as session:
        recovery_emails = (
            session.query(CommunicationNotification)
            .filter_by(
                template_id="email.catalog.mpesa_connection_recovered",
            )
            .all()
        )
        assert len(recovery_emails) == 1
        assert recovery_emails[0].recipient == "admin@example.com"
        assert "minutes" in recovery_emails[0].metadata_json["text"]
        provider = session.query(PaymentProvider).filter_by(id=saved["id"]).one()
        assert provider.health_details["callback_status"] == "received"
        assert "degraded_since" not in provider.health_details
        assert session.query(CommunicationOutboxEntry).count() == 3


def test_mpesa_validation_failure_queues_safe_catalog_notice(mpesa_service):
    service, factory = mpesa_service
    with factory() as session:
        session.add(UserAccount(
            id="test-admin",
            tenant_id="tenant-a",
            username="Integration admin",
            email="ADMIN@EXAMPLE.COM",
            attributes={"email_verified": True},
        ))
        session.commit()

    _save(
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
    with pytest.raises(MpesaConfigurationError, match="does not match"):
        service.test_connection(
            "tenant-a",
            "test-admin",
            environment="production",
            account_type="PAYBILL",
            organization_id="org-a",
        )

    with factory() as session:
        notification = session.query(CommunicationNotification).one()
        assert notification.template_id == "email.catalog.mpesa_configuration_validation_failed"
        assert notification.recipient == "admin@example.com"
        assert "Environment" in notification.metadata_json["text"]
        assert "consumer-secret" not in notification.metadata_json["text"]
        assert session.query(CommunicationOutboxEntry).count() == 1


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


@pytest.mark.parametrize(
    ("environment", "host", "label", "wrong_label"),
    [
        ("sandbox", "sandbox.safaricom.co.ke", "Sandbox", "Production"),
        ("production", "api.safaricom.co.ke", "Production", "Sandbox"),
    ],
)
def test_environment_authentication_failure_has_safe_actionable_error(
    mpesa_service, environment, host, label, wrong_label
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
            "environment": environment,
            "consumer_key": "do-not-log-consumer-key",
            "consumer_secret": "do-not-log-consumer-secret",
        },
    )

    def rejected_authentication(request, _timeout):
        assert urlsplit(request.full_url).hostname == host
        raise HTTPError(request.full_url, 401, "provider response must not escape", {}, None)

    service.request_url = rejected_authentication
    with pytest.raises(MpesaConfigurationError) as error:
        service.test_connection(
            "tenant-a",
            "test-admin",
            environment=environment,
            account_type="PAYBILL",
            organization_id="org-a",
        )

    assert error.value.code == "daraja_credentials_rejected"
    assert label in str(error.value)
    assert wrong_label not in str(error.value)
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


def test_mpesa_service_detection_is_tenant_scoped_and_operation_callbacks_are_configured(
    mpesa_service,
    monkeypatch,
):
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
    assert services["C2B"]["configurationStatus"] == "CONFIGURATION_REQUIRED"
    assert services["C2B"]["enabled"] is False
    for service_code in ("STK_PUSH", "B2C", "B2B", "REVERSAL"):
        assert services[service_code]["requirementStatus"] == "NOT_DETECTED"
        assert services[service_code]["enabled"] is False
        assert services[service_code]["callbacks"] == []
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
    assert verification_error.value.code == "service_out_of_scope"
    with pytest.raises(MpesaConfigurationError) as enable_error:
        integrations.set_service_enabled(
            "tenant-a",
            integration["id"],
            "STK_PUSH",
            True,
            "test-admin",
            organization_id="org-a",
        )
    assert enable_error.value.code == "service_out_of_scope"
    verification_id = integrations.start_verification(
        "tenant-a", integration["id"], "test-admin", organization_id="org-a"
    )
    history = integrations.verification_history(
        "tenant-a", integration["id"], organization_id="org-a"
    )
    assert history[0]["id"] == verification_id
    assert history[0]["status"] == "QUEUED"
    with factory() as session:
        session.add(UserAccount(
            id="test-admin",
            tenant_id="tenant-a",
            username="Integration admin",
            email="ADMIN@EXAMPLE.COM",
            attributes={"email_verified": True},
        ))
        session.commit()
    monkeypatch.setattr(configuration, "test_connection", lambda *_args, **_kwargs: {})
    assert integrations.run_verification_job(
        "tenant-a",
        integration["id"],
        verification_id,
    ) == {"status": "verified"}
    with factory() as session:
        connection_email = session.query(CommunicationNotification).one()
        assert connection_email.template_id == "email.catalog.mpesa_connection_established"
        assert connection_email.recipient == "admin@example.com"
        assert session.query(CommunicationOutboxEntry).count() == 1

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
    assert restored_services["STK_PUSH"]["requirementStatus"] == "NOT_DETECTED"
    assert restored_services["STK_PUSH"]["callbacks"] == []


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
    with factory() as session:
        provider = session.query(PaymentProvider).filter_by(
            id=saved["id"],
        ).one()
        assert isinstance(provider.health_details["degraded_since"], str)


def test_failed_reverification_of_connected_integration_queues_one_safe_degradation_notice(mpesa_service):
    configuration, factory = mpesa_service
    with factory() as session:
        session.add(UserAccount(
            id="test-admin",
            tenant_id="tenant-a",
            username="Integration admin",
            email="ADMIN@EXAMPLE.COM",
            attributes={"email_verified": True},
        ))
        session.commit()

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
    with factory() as session:
        provider = session.query(PaymentProvider).filter_by(id=saved["id"]).one()
        provider.connection_status = "connected"
        provider.health_status = "healthy"
        session.commit()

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
    integrations.fail_queued_verification(
        "tenant-a",
        verification_id,
        "daraja_credentials_rejected",
        organization_id="org-a",
    )

    with factory() as session:
        notifications = session.query(CommunicationNotification).filter_by(
            template_id="email.catalog.mpesa_connection_degraded",
        ).all()
        assert len(notifications) == 1
        notice = notifications[0]
        assert notice.recipient == "admin@example.com"
        assert "could be delayed" in notice.metadata_json["text"]
        assert integration["id"] in notice.metadata_json["text"]
        assert "daraja_credentials_rejected" not in notice.metadata_json["text"]
        assert session.query(CommunicationOutboxEntry).filter_by(
            notification_id=notice.id,
        ).count() == 1


@pytest.mark.parametrize(
    "use_case",
    [
        "online_payments",
        "supplier_payouts",
        "business_transfers",
        "payment_reversals",
    ],
)
def test_payment_execution_use_cases_are_not_detected(use_case):
    detected = detect_mpesa_services(
        industry="",
        organization_type="",
        use_cases=[use_case],
    )
    assert detected["C2B"]["detected"] is True
    assert all(
        not detected[service_code]["detected"]
        for service_code in ("STK_PUSH", "B2C", "B2B", "REVERSAL")
    )


def test_declared_c2b_use_case_detects_inbound_collection_only():
    detected = detect_mpesa_services(
        industry="",
        organization_type="",
        use_cases=["receive_payments"],
    )
    assert detected["C2B"]["detected"] is True
    assert all(
        not detected[service_code]["detected"]
        for service_code in ("STK_PUSH", "B2C", "B2B", "REVERSAL")
    )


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
    assert result["isConfigured"] is True
    assert result["status"] == "pending_callback"
    assert result["environment"] == environment
    assert result["callbackUrls"]["c2bConfirmation"].endswith("/confirmation")
    assert any(expected_host in request.full_url for request in seen)
    assert any("/mpesa/c2b/v2/registerurl" in request.full_url for request in seen)
    registration_request = next(request for request in seen if "/mpesa/c2b/v2/registerurl" in request.full_url)
    registration_payload = json.loads(registration_request.data)
    assert registration_payload["ShortCode"] == shortcode
    assert result["callbackUrls"]["c2bConfirmation"] == (
        f"https://api.pesaguard.co.ke/webhook/mpesa/{environment}/confirmation"
    )
    confirmation_url = urlsplit(registration_payload["ConfirmationURL"])
    assert confirmation_url.path == urlsplit(result["callbackUrls"]["c2bConfirmation"]).path
    assert len(parse_qs(confirmation_url.query)["token"][0]) >= 32
    assert "token=" not in str(result)
    assert service.mark_callback_received_for_tenant(
        "tenant-a",
        shortcode,
        environment,
        organization_id="org-a",
    ) is True
    assert service.get("tenant-a", account_type, organization_id="org-a")["callbackStatus"] == "received"


def test_mpesa_callback_token_is_integration_and_organization_scoped(mpesa_service):
    service, _ = mpesa_service
    saved = _save(
        service,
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

    def fake_request(request, _timeout):
        if "oauth/v1/generate" in request.full_url:
            return b'{"access_token":"sandbox-access-token"}'
        return b'{"ResponseCode":"0","ResponseDescription":"Success"}'

    integrations = MpesaIntegrationService(service.session_factory, service)
    integration = integrations.sync_provider(
        "tenant-a",
        saved["id"],
        organization_id="org-a",
    )
    assert integration is not None
    assert service.verify_callback_token(
        "tenant-a",
        "org-a",
        integration["id"],
        None,
    ) is None

    service.request_url = fake_request
    service.test_connection(
        "tenant-a",
        "test-admin",
        environment="sandbox",
        account_type="PAYBILL",
        organization_id="org-a",
    )
    with service.session_factory() as session:
        provider = session.query(PaymentProvider).filter_by(id=saved["id"]).one()
        token = service._decrypt(
            provider.id,
            "callback_secret",
            provider.credentials["callback_secret"],
        )
        assert token not in str(provider.credentials)

    assert service.verify_callback_token(
        "tenant-a",
        "org-a",
        integration["id"],
        token,
    )
    assert not service.verify_callback_token(
        "tenant-a",
        "org-a",
        integration["id"],
        f"{token}wrong",
    )
    assert not service.verify_callback_token(
        "tenant-a",
        "org-b",
        integration["id"],
        token,
    )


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


def _configured_ingestion_evidence(mpesa_service, environment):
    service, factory = mpesa_service
    observed_at = datetime.now(timezone.utc)
    provider = _save(
        service, "tenant-a", "test-admin",
        {
            "account_type": "PAYBILL",
            "shortcode": "600001",
            "business_identifier_name": "Synthetic evidence",
            "environment": environment,
            "consumer_key": "test-consumer-key",
            "consumer_secret": "test-consumer-secret",
        },
        draft=True,
    )
    integration = MpesaIntegrationService(factory, service).sync_provider(
        "tenant-a", provider["id"], organization_id="org-a",
    )
    with factory() as session:
        row = session.get(PaymentProvider, provider["id"])
        row.status = "active"
        row.connection_status = "connected"
        registration_at = observed_at - timedelta(minutes=1)
        # Deliberately newer: the generic provider health API may update this.
        row.connection_checked_at = observed_at + timedelta(minutes=1)
        row.health_details = {
            "check": "daraja_callback_registration",
            "environment": environment,
            "callback_status": "received",
            "callback_registered_at": registration_at.isoformat(),
            "checked_at": registration_at.isoformat(),
        }
        session.commit()
    return integration["id"], observed_at


@pytest.mark.parametrize("environment", ["sandbox", "production"])
@pytest.mark.parametrize(
    "scenario",
    [
        "recorded",
        "receipt_only",
        "processed_without_record",
        "different_receipt",
        "different_transaction_tenant",
        "different_transaction_organization",
        "different_transaction_integration",
        "different_callback_environment",
        "different_callback_integration",
        "before_registration",
        "without_registration",
        "legacy_registration_marker",
        "transaction_before_callback",
        "failed_transaction",
        "quarantined_transaction",
    ],
)
def test_ingestion_status_requires_current_scoped_callback_and_ledger_evidence(
    mpesa_service, environment, scenario
):
    service, factory = mpesa_service
    integration, observed_at = _configured_ingestion_evidence(mpesa_service, environment)
    reference = "SYNTHETIC-RECEIPT"
    other_environment = "production" if environment == "sandbox" else "sandbox"
    event_environment = other_environment if scenario == "different_callback_environment" else environment
    event_integration = "other-integration" if scenario == "different_callback_integration" else integration
    arrival = (
        observed_at - timedelta(minutes=2)
        if scenario == "before_registration" else observed_at
    )
    recorded_at = (
        arrival - timedelta(seconds=1)
        if scenario == "transaction_before_callback" else arrival + timedelta(seconds=1)
    )
    with factory() as session:
        if scenario in {"without_registration", "legacy_registration_marker"}:
            row = session.query(PaymentProvider).filter_by(tenant_id="tenant-a").one()
            health = dict(row.health_details)
            health.pop("callback_registered_at")
            if scenario == "without_registration":
                health["check"] = "generic_health_check"
            row.health_details = health
        session.add(MpesaCallbackInboxEvent(
            tenant_id="tenant-a",
            organization_id="org-a",
            integration_id=event_integration,
            environment=event_environment,
            provider_account_scope=f"{event_environment}:{event_integration}",
            provider_transaction_id=reference,
            payload_hash="a" * 64,
            payload_ciphertext="unused-encrypted-evidence",
            status="pending" if scenario == "receipt_only" else "processed",
            received_at=arrival,
        ))
        if scenario != "processed_without_record":
            transaction_reference = "OTHER-RECEIPT" if scenario == "different_receipt" else reference
            session.add(Transaction(
                tenant_id="tenant-b" if scenario == "different_transaction_tenant" else "tenant-a",
                organization_id="org-b" if scenario == "different_transaction_organization" else "org-a",
                provider_account_id=(
                    "other-integration" if scenario == "different_transaction_integration" else integration
                ),
                provider="mpesa",
                trans_id=transaction_reference,
                provider_transaction_id=transaction_reference,
                trans_amount=1,
                currency="KES",
                msisdn="synthetic-phone",
                business_short_code="600001",
                trans_time="20260101000000",
                raw_payload={"synthetic": True},
                status="FAILED" if scenario == "failed_transaction" else "RECEIVED",
                lifecycle_stage="QUARANTINED" if scenario == "quarantined_transaction" else "STORED",
                created_at=recorded_at,
            ))
        session.commit()

    record = service.get("tenant-a", "PAYBILL", environment, organization_id="org-a")
    expected = "recorded" if scenario in {"recorded", "legacy_registration_marker"} else "not_observed"
    assert record["callbackStatus"] == "received"
    assert record["transactionIngestionStatus"] == expected
    assert reference not in str(record)
    assert "synthetic-phone" not in str(record)
    assert "unused-encrypted-evidence" not in str(record)


def test_ingestion_status_unavailable_leaves_the_configuration_readable(mpesa_service, monkeypatch):
    service, _ = mpesa_service
    _configured_ingestion_evidence(mpesa_service, "production")

    def failed_query(*_args):
        raise OperationalError("query", {}, Exception("sensitive database detail"))

    monkeypatch.setattr(service, "_transaction_ingestion_status", failed_query)
    record = service.get("tenant-a", "PAYBILL", "production", organization_id="org-a")
    assert record["environment"] == "production"
    assert record["transactionIngestionStatus"] == "unavailable"
    assert "sensitive database detail" not in str(record)


def test_environment_only_configuration_lookup_never_returns_another_environment(mpesa_service, monkeypatch):
    service, _ = mpesa_service
    monkeypatch.setattr(service, "_has_local_sandbox_credentials", lambda: True)
    empty_live = service.get("tenant-a", environment="production", organization_id="org-a")
    assert empty_live["environment"] == "production"
    assert empty_live["id"] == ""
    assert empty_live["environmentCredentialsAvailable"] is False
    assert empty_live["transactionIngestionStatus"] == "not_observed"

    saved = _save(
        service, "tenant-a", "test-admin",
        {
            "account_type": "PAYBILL",
            "shortcode": "600001",
            "business_identifier_name": "Test Sandbox",
            "environment": "sandbox",
            "consumer_key": "sandbox-key",
            "consumer_secret": "sandbox-secret",
        },
        draft=True,
    )
    live = service.get("tenant-a", environment="production", organization_id="org-a")
    assert live["environment"] == "production"
    assert live["id"] == ""
    assert live["credentialsConfigured"]["consumerKey"] is False
    assert live["environmentCredentialsAvailable"] is False
    sandbox = service.get("tenant-a", environment="sandbox", organization_id="org-a")
    assert sandbox["id"] == saved["id"]
    assert sandbox["environment"] == "sandbox"
