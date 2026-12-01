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
    MpesaOperationCorrelation,
    MpesaServiceConfiguration,
    Organization,
    PaymentProvider,
    Transaction,
)
from mpesa_configuration import MpesaConfigurationError, MpesaConfigurationService
from mpesa_integration_service import MpesaIntegrationService
from mpesa_operation_service import MpesaOperationService
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker


def test_legacy_operation_service_import_uses_transaction_module():
    legacy = importlib.import_module("mpesa_operation_service")
    transaction_module = importlib.import_module(
        "pesaguard.modules.transactions.application.mpesa_operations"
    )
    assert legacy.MpesaOperationService is transaction_module.MpesaOperationService


@pytest.fixture
def operation_context(monkeypatch):
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY", "53" * 32)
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
            "security_credential": "encrypted-daraja-credential",
            "initiator_name": "initiator",
        },
        organization_id="org-a",
    )
    integrations = MpesaIntegrationService(factory, configuration)
    integration = integrations.sync_provider(
        "tenant-a",
        saved["id"],
        actor_id="admin-a",
        organization_id="org-a",
        submitted_profile={
            "use_cases": [
                "supplier_payouts",
                "business_transfers",
                "payment_reversals",
            ]
        },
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
        submitted_profile={
            "use_cases": [
                "supplier_payouts",
                "business_transfers",
                "payment_reversals",
            ]
        },
    )
    assert integration is not None
    captured = {}
    ingestion_calls = []

    def fake_request(request, timeout):
        if "oauth/v1/generate" in request.full_url:
            return b'{"access_token":"mock-access-token"}'
        body = json.loads(request.data)
        route = body["ResultURL"]
        captured["callback_token"] = parse_qs(urlsplit(route).query)["token"][0]
        captured["request_body"] = body
        captured["request_url"] = request.full_url
        with factory() as session:
            records = session.query(MpesaOperationCorrelation).all()
            captured["pre_dispatch_state"] = records[-1].state
            captured["pre_dispatch_ids"] = (
                records[-1].originator_conversation_id,
                records[-1].conversation_id,
            )
        return (
            b'{"ResponseCode":"0","OriginatorConversationID":"originator-001",'
            b'"ConversationID":"conversation-001"}'
        )

    class FakeIngestion:
        def ingest_mpesa_operation(self, payload, *, tenant_id):
            ingestion_calls.append((payload, tenant_id))
            return SimpleNamespace(
                result=ProcessResult.STORED,
                envelope=SimpleNamespace(idempotency_key="operation-receipt-RCPT123"),
            )

    operations = MpesaOperationService(
        factory,
        configuration,
        FakeIngestion(),
        request_url=fake_request,
    )
    yield factory, operations, captured, ingestion_calls, integration["id"]
    engine.dispose()


def _successful_result():
    completed = datetime.now(ZoneInfo("Africa/Nairobi")).strftime("%Y%m%d%H%M%S")
    return {
        "Result": {
            "OriginatorConversationID": "originator-001",
            "ConversationID": "conversation-001",
            "ResultCode": 0,
            "ResultParameters": {
                "ResultParameter": [
                    {"Key": "TransactionReceipt", "Value": "RCPT123"},
                    {"Key": "TransactionAmount", "Value": 150},
                    {"Key": "TransactionCompletedDateTime", "Value": completed},
                ]
            },
        }
    }


def _initiate(context, service_code="B2C", **overrides):
    _, operations, _, _, integration_id = context
    options = {
        "amount": "150",
        "idempotency_key": f"request-{service_code.lower()}-01",
        "confirmed": True,
        "party_b": "+254712345678" if service_code == "B2C" else "600002",
        "account_reference": "INVOICE123",
    }
    options.update(overrides)
    return operations.initiate(
        "tenant-a",
        "org-a",
        integration_id,
        service_code,
        **options,
    )


def test_b2c_and_b2b_requests_are_scoped_idempotent_and_securely_correlated(operation_context):
    factory, operations, captured, _, integration_id = operation_context
    result = _initiate(operation_context, "B2C")

    assert result["status"] == "pending"
    assert captured["pre_dispatch_state"] == "DISPATCHING"
    assert captured["pre_dispatch_ids"] == (None, None)
    assert captured["request_url"].endswith("/mpesa/b2c/v3/paymentrequest")
    assert captured["request_body"]["InitiatorName"] == "initiator"
    assert captured["request_body"]["PartyA"] == "600001"
    assert captured["request_body"]["PartyB"] == "254712345678"
    assert captured["request_body"]["Amount"] == 150
    with factory() as session:
        correlation = session.query(MpesaOperationCorrelation).one()
        assert correlation.organization_id == "org-a"
        assert correlation.environment == "sandbox"
        assert correlation.originator_conversation_id == "originator-001"
        assert correlation.party_masked.endswith("5678")
        assert correlation.party_digest != "254712345678"

    duplicate = _initiate(operation_context, "B2C")
    assert duplicate == result
    with pytest.raises(MpesaConfigurationError) as error:
        operations.initiate(
            "tenant-a",
            "org-b",
            integration_id,
            "B2C",
            amount="151",
            idempotency_key="request-b2c-02",
            confirmed=True,
            party_b="+254712345678",
        )
    assert error.value.status_code == 404

    b2b = _initiate(
        operation_context,
        "B2B",
        idempotency_key="request-b2b-01",
    )
    assert b2b["status"] == "pending"
    assert captured["request_url"].endswith("/mpesa/b2b/v1/paymentrequest")
    assert captured["request_body"]["CommandID"] == "BusinessPayBill"
    assert captured["request_body"]["RecieverIdentifierType"] == "2"
    assert captured["request_body"]["AccountReference"] == "INVOICE123"


def test_operation_callbacks_authenticate_environment_match_and_replay_safely(operation_context):
    factory, operations, captured, ingestion_calls, integration_id = operation_context
    _initiate(operation_context)
    payload = _successful_result()

    result, status = operations.ingest_callback(
        "sandbox", "B2C", "result", "☃" * 32, payload
    )
    assert (result["ResultCode"], status) == (1, 400)
    assert ingestion_calls == []

    result, status = operations.ingest_callback(
        "sandbox", "B2C", "result", "not-a-valid-callback-token-123456", payload
    )
    assert (result["ResultCode"], status) == (1, 403)
    assert ingestion_calls == []

    result, status = operations.ingest_callback(
        "production", "B2C", "result", captured["callback_token"], payload
    )
    assert (result["ResultCode"], status) == (1, 404)
    assert ingestion_calls == []

    result, status = operations.ingest_callback(
        "sandbox", "B2C", "result", captured["callback_token"], payload
    )
    assert (result["ResultCode"], status) == (0, 200)
    assert ingestion_calls[0][0]["transaction_type"] == "B2C"
    assert ingestion_calls[0][0]["currency"] == "KES"
    assert ingestion_calls[0][1] == "tenant-a"

    duplicate, duplicate_status = operations.ingest_callback(
        "sandbox", "B2C", "result", captured["callback_token"], payload
    )
    assert duplicate_status == 200
    assert duplicate["ResultDesc"] == "Duplicate callback accepted"
    assert len(ingestion_calls) == 1

    conflicting = _successful_result()
    conflicting["Result"]["ResultDesc"] = "Different callback"
    response, response_status = operations.ingest_callback(
        "sandbox", "B2C", "result", captured["callback_token"], conflicting
    )
    assert (response["ResultCode"], response_status) == (1, 409)

    with factory() as session:
        correlation = session.query(MpesaOperationCorrelation).one()
        service = session.query(MpesaServiceConfiguration).filter_by(
            organization_id="org-a",
            integration_id=integration_id,
            service_code="B2C",
        ).one()
        assert correlation.state == "SUCCEEDED"
        assert service.enabled is True
        assert service.operational_status == "ENABLED"
        assert service.verification_status == "VERIFIED"


@pytest.mark.parametrize(
    "uncertain_state", ["PENDING", "DISPATCH_FAILED", "REVIEW_REQUIRED"]
)
def test_reversal_reserves_amount_and_rejects_over_reversal(operation_context, uncertain_state):
    factory, operations, captured, _, integration_id = operation_context
    with factory() as session:
        session.add(Transaction(
            id="txn-original-001",
            trans_id="ORIGINAL123",
            tenant_id="tenant-a",
            provider_account_id="600001",
            provider="mpesa",
            idempotency_key="original-idempotency",
            provider_transaction_id="ORIGINAL123",
            trans_amount=1000,
            currency="KES",
            msisdn="+254712345678",
            business_short_code="600001",
            trans_time="20260101090000",
            raw_payload={"TransID": "ORIGINAL123"},
            status="RECONCILED",
            lifecycle_stage="STORED",
        ))
        session.commit()

    result = _initiate(
        operation_context,
        "REVERSAL",
        amount="600",
        idempotency_key="request-reversal-1",
        original_transaction_id="ORIGINAL123",
        party_b=None,
    )
    assert result["status"] == "pending"
    assert captured["request_url"].endswith("/mpesa/reversal/v1/request")
    assert captured["request_body"]["TransactionID"] == "ORIGINAL123"
    assert captured["request_body"]["CommandID"] == "TransactionReversal"

    with factory() as session:
        correlation = session.query(MpesaOperationCorrelation).one()
        correlation.state = uncertain_state
        session.commit()

    with pytest.raises(MpesaConfigurationError) as error:
        operations.initiate(
            "tenant-a",
            "org-a",
            integration_id,
            "REVERSAL",
            amount="500",
            idempotency_key="request-reversal-2",
            confirmed=True,
            original_transaction_id="ORIGINAL123",
        )
    assert error.value.code == "reversal_amount_exceeds_original"


def test_malformed_operation_callback_does_not_change_correlation(operation_context):
    factory, operations, captured, _, _ = operation_context
    _initiate(operation_context)
    malformed = {
        "Result": {
            "OriginatorConversationID": "originator-001",
            "ConversationID": "conversation-001",
            "ResultCode": "not-a-number",
        }
    }

    response, status = operations.ingest_callback(
        "sandbox", "B2C", "result", captured["callback_token"], malformed
    )

    assert (response["ResultCode"], status) == (1, 400)
    with factory() as session:
        correlation = session.query(MpesaOperationCorrelation).one()
        assert correlation.state == "PENDING"
        assert correlation.callback_payload_digest is None
        assert correlation.callback_received_at is None


def test_operation_callback_timeout_is_terminal_and_does_not_ingest(operation_context):
    factory, operations, captured, ingestion_calls, _ = operation_context
    _initiate(operation_context)
    timeout_payload = {
        "Result": {
            "OriginatorConversationID": "originator-001",
            "ConversationID": "conversation-001",
            "ResultCode": 1,
        }
    }
    response, status = operations.ingest_callback(
        "sandbox", "B2C", "timeout", captured["callback_token"], timeout_payload
    )
    assert (response["ResultCode"], status) == (0, 200)
    assert ingestion_calls == []
    with factory() as session:
        assert session.query(MpesaOperationCorrelation).one().state == "TIMED_OUT"


def test_operation_requires_explicit_financial_confirmation(operation_context):
    with pytest.raises(MpesaConfigurationError) as error:
        _initiate(operation_context, "B2C", confirmed=False)
    assert error.value.code == "confirmation_required"
