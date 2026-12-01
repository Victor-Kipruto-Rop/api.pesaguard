import importlib
import json
from datetime import datetime
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit
from zoneinfo import ZoneInfo

import pytest
from action_audit import Base as AuditBase
from event_store import ProcessResult
from models import (
    Base,
    MpesaServiceConfiguration,
    MpesaStkCorrelation,
    Organization,
    PaymentProvider,
)
from mpesa_configuration import MpesaConfigurationError, MpesaConfigurationService
from mpesa_integration_service import MpesaIntegrationService
from mpesa_stk_service import MpesaStkService
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker


def test_legacy_stk_service_import_uses_mpesa_integration_module():
    legacy = importlib.import_module("mpesa_stk_service")
    integration_module = importlib.import_module("pesaguard.integrations.mpesa.stk")
    assert legacy.MpesaStkService is integration_module.MpesaStkService


@pytest.fixture
def stk_context(monkeypatch):
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY", "31" * 32)
    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY_VERSION", "1")
    monkeypatch.setenv("PESAGUARD_PUBLIC_API_BASE_URL", "https://api.pesaguard.co.ke")
    with factory() as session:
        session.add(Organization(
            id="org-a",
            tenant_id="tenant-a",
            name="Organization A",
            slug="organization-a",
        ))
        session.commit()

    configuration = MpesaConfigurationService(factory)
    saved = configuration.save(
        "tenant-a",
        "admin-a",
        {
            "account_type": "PAYBILL",
            "shortcode": "600001",
            "business_identifier_name": "Example Merchant",
            "environment": "sandbox",
            "consumer_key": "test-consumer-key",
            "consumer_secret": "test-consumer-secret",
            "passkey": "test-passkey",
        },
        organization_id="org-a",
    )
    integrations = MpesaIntegrationService(factory, configuration)
    integration = integrations.sync_provider(
        "tenant-a",
        saved["id"],
        actor_id="admin-a",
        organization_id="org-a",
        submitted_profile={"use_cases": ["online_payments"]},
    )
    assert integration is not None
    with factory() as session:
        provider = session.query(PaymentProvider).filter_by(id=saved["id"]).one()
        provider.status = "active"
        provider.connection_status = "connected"
        session.commit()
    integration = integrations.sync_provider(
        "tenant-a",
        saved["id"],
        actor_id="admin-a",
        organization_id="org-a",
        submitted_profile={"use_cases": ["online_payments"]},
    )
    assert integration is not None
    captured = {}
    ingestion_calls = []

    def fake_request(request, timeout):
        if "oauth/v1/generate" in request.full_url:
            return b'{"access_token":"mock-access-token"}'
        body = json.loads(request.data)
        callback_url = urlsplit(body["CallBackURL"])
        captured["callback_token"] = parse_qs(callback_url.query)["token"][0]
        with factory() as session:
            correlation = session.query(MpesaStkCorrelation).one()
            captured["pre_dispatch_state"] = correlation.state
            captured["pre_dispatch_ids"] = (
                correlation.merchant_request_id,
                correlation.checkout_request_id,
            )
        return (
            b'{"ResponseCode":"0","MerchantRequestID":"merchant-001",'
            b'"CheckoutRequestID":"checkout-001"}'
        )

    class FakeIngestion:
        def ingest(self, provider, payload, *, tenant_id):
            ingestion_calls.append((provider, payload, tenant_id))
            return SimpleNamespace(
                result=ProcessResult.STORED,
                envelope=SimpleNamespace(idempotency_key="stk-receipt-RCPT123"),
            )

    stk = MpesaStkService(
        factory,
        configuration,
        integrations,
        FakeIngestion(),
        request_url=fake_request,
    )
    yield factory, integrations, stk, captured, ingestion_calls, integration["id"]
    engine.dispose()


def _successful_callback():
    transaction_date = datetime.now(ZoneInfo("Africa/Nairobi")).strftime("%Y%m%d%H%M%S")
    return {
        "Body": {
            "stkCallback": {
                "MerchantRequestID": "merchant-001",
                "CheckoutRequestID": "checkout-001",
                "ResultCode": 0,
                "ResultDesc": "The service request is processed successfully.",
                "CallbackMetadata": {
                    "Item": [
                        {"Name": "Amount", "Value": 150},
                        {"Name": "MpesaReceiptNumber", "Value": "RCPT123"},
                        {"Name": "TransactionDate", "Value": transaction_date},
                        {"Name": "PhoneNumber", "Value": "254712345678"},
                    ]
                },
            }
        }
    }


def test_stk_request_is_correlated_before_dispatch_and_scoped(stk_context):
    factory, _, stk, captured, _, integration_id = stk_context
    result = stk.initiate(
        "tenant-a",
        "org-a",
        integration_id,
        phone_number="+254712345678",
        amount="150",
        idempotency_key="request-001",
    )

    assert captured["pre_dispatch_state"] == "DISPATCHING"
    assert captured["pre_dispatch_ids"] == (None, None)
    assert result["status"] == "pending"
    with factory() as session:
        correlation = session.query(MpesaStkCorrelation).one()
        assert correlation.organization_id == "org-a"
        assert correlation.environment == "sandbox"
        assert correlation.merchant_request_id == "merchant-001"
        assert correlation.checkout_request_id == "checkout-001"
        assert correlation.phone_digest != "254712345678"
    with pytest.raises(MpesaConfigurationError) as error:
        stk.initiate(
            "tenant-a",
            "org-b",
            integration_id,
            phone_number="+254712345678",
            amount="150",
            idempotency_key="request-002",
        )
    assert error.value.status_code == 404


def test_stk_callback_rejects_spoof_replay_and_promotes_only_after_ingestion(stk_context):
    factory, _, stk, captured, ingestion_calls, integration_id = stk_context
    stk.initiate(
        "tenant-a",
        "org-a",
        integration_id,
        phone_number="+254712345678",
        amount=150,
        idempotency_key="request-001",
    )
    payload = _successful_callback()

    invalid_token, invalid_status = stk.ingest_callback(
        "sandbox", "☃" * 32, payload
    )
    assert (invalid_token["ResultCode"], invalid_status) == (1, 400)
    assert ingestion_calls == []

    result, status = stk.ingest_callback("sandbox", "wrong-token-value-123456789012345", payload)
    assert (result["ResultCode"], status) == (1, 403)
    assert ingestion_calls == []

    result, status = stk.ingest_callback(
        "production", captured["callback_token"], payload
    )
    assert (result["ResultCode"], status) == (1, 404)
    assert ingestion_calls == []

    result, status = stk.ingest_callback(
        "sandbox", captured["callback_token"], payload
    )
    assert (result["ResultCode"], status) == (0, 200)
    assert len(ingestion_calls) == 1
    assert ingestion_calls[0][1]["Currency"] == "KES"
    assert ingestion_calls[0][1]["environment"] == "sandbox"

    duplicate, duplicate_status = stk.ingest_callback(
        "sandbox", captured["callback_token"], payload
    )
    assert duplicate_status == 200
    assert duplicate["ResultDesc"] == "Duplicate callback accepted"
    assert len(ingestion_calls) == 1

    conflicting = _successful_callback()
    conflicting["Body"]["stkCallback"]["ResultDesc"] = "Different replay"
    conflict, conflict_status = stk.ingest_callback(
        "sandbox", captured["callback_token"], conflicting
    )
    assert (conflict["ResultCode"], conflict_status) == (1, 409)

    with factory() as session:
        correlation = session.query(MpesaStkCorrelation).one()
        service = session.query(MpesaServiceConfiguration).filter_by(
            integration_id=integration_id,
            organization_id="org-a",
            service_code="STK_PUSH",
        ).one()
        assert correlation.state == "SUCCEEDED"
        assert service.enabled is True
        assert service.operational_status == "ENABLED"
        assert service.verification_status == "VERIFIED"


def test_stk_callback_amount_mismatch_does_not_ingest_or_complete(stk_context):
    factory, _, stk, captured, ingestion_calls, integration_id = stk_context
    stk.initiate(
        "tenant-a",
        "org-a",
        integration_id,
        phone_number="+254712345678",
        amount=150,
        idempotency_key="request-001",
    )
    payload = _successful_callback()
    payload["Body"]["stkCallback"]["CallbackMetadata"]["Item"][0]["Value"] = 151

    result, status = stk.ingest_callback(
        "sandbox", captured["callback_token"], payload
    )

    assert (result["ResultCode"], status) == (1, 400)
    assert ingestion_calls == []
    with factory() as session:
        assert session.query(MpesaStkCorrelation).one().state == "PENDING"
