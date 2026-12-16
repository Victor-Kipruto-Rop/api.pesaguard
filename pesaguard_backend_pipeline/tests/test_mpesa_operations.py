import importlib
import hashlib
from datetime import datetime
from decimal import Decimal
from types import SimpleNamespace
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
)
from mpesa_configuration import MpesaConfigurationService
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
        },
        organization_id="org-a",
    )
    integrations = MpesaIntegrationService(factory, configuration)
    integration = integrations.sync_provider(
        "tenant-a",
        saved["id"],
        actor_id="admin-a",
        organization_id="org-a",
        submitted_profile={"use_cases": ["receive_payments"]},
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
        submitted_profile={"use_cases": ["receive_payments"]},
    )
    assert integration is not None
    callback_token = "legacy-operation-callback-token-123456789012"
    captured = {"callback_token": callback_token}
    ingestion_calls = []

    class FakeIngestion:
        def ingest_mpesa_operation(self, payload, *, tenant_id, organization_id):
            ingestion_calls.append((payload, tenant_id, organization_id))
            return SimpleNamespace(
                result=ProcessResult.STORED,
                envelope=SimpleNamespace(idempotency_key="operation-receipt-RCPT123"),
            )

    with factory() as session:
        session.add(MpesaOperationCorrelation(
            id="legacy-operation-001",
            tenant_id="tenant-a",
            organization_id="org-a",
            integration_id=integration["id"],
            service_code="B2C",
            environment="sandbox",
            idempotency_key="legacy-operation-request-001",
            callback_token_digest=hashlib.sha256(callback_token.encode("ascii")).hexdigest(),
            amount=Decimal("150.00"),
            party_masked="****5678",
            originator_conversation_id="originator-001",
            conversation_id="conversation-001",
            state="PENDING",
        ))
        session.commit()

    operations = MpesaOperationService(
        factory,
        FakeIngestion(),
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


def test_operation_service_is_read_only_and_status_is_organization_scoped(operation_context):
    factory, operations, _, _, _ = operation_context
    assert not hasattr(operations, "initiate")
    assert operations.get_status(
        "tenant-a", "org-a", "legacy-operation-001"
    ) == {
        "requestId": "legacy-operation-001",
        "serviceCode": "B2C",
        "status": "pending",
    }
    assert operations.get_status(
        "tenant-b", "org-a", "legacy-operation-001"
    ) is None
    with factory() as session:
        correlation = session.query(MpesaOperationCorrelation).one()
        assert correlation.organization_id == "org-a"
        assert correlation.environment == "sandbox"
        assert correlation.party_masked.endswith("5678")


def test_operation_callbacks_authenticate_environment_match_and_replay_safely(operation_context):
    factory, operations, captured, ingestion_calls, integration_id = operation_context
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
    assert ingestion_calls[0][2] == "org-a"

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
        assert service.enabled is False
        assert service.operational_status == "NOT_DETECTED"
        assert service.verification_status == "NOT_DETECTED"


def test_malformed_operation_callback_does_not_change_correlation(operation_context):
    factory, operations, captured, _, _ = operation_context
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


def test_operation_callback_rejects_execution_service_not_in_legacy_scope(operation_context):
    _, operations, captured, _, _ = operation_context
    response, status = operations.ingest_callback(
        "sandbox", "STK_PUSH", "result", captured["callback_token"], _successful_result()
    )
    assert (response["ResultCode"], status) == (1, 400)
