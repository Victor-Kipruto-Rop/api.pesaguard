from datetime import datetime, timezone
from decimal import Decimal
from types import SimpleNamespace

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from models import ReconciliationConfiguration, Transaction
from reconciliation_configuration import (
    evaluate_configuration_test,
    fetch_source_transactions,
    transaction_record,
    validate_reconciliation_configuration,
)


def _transaction(source: str, transaction_id: str, reference: str, amount: str, timestamp: str):
    return SimpleNamespace(
        provider=source,
        trans_id=transaction_id,
        provider_transaction_id=transaction_id,
        trans_amount=Decimal(amount),
        currency="KES",
        trans_time=timestamp,
        msisdn="254700000000",
        status="RECEIVED",
        created_at=datetime(2026, 10, 13, 12, 0, tzinfo=timezone.utc),
        raw_payload={
            "TransID": transaction_id,
            "TransAmount": amount,
            "Currency": "KES",
            "TransTime": timestamp,
            "provider_reference": reference,
        },
    )


def _configuration():
    return {
        "name": "Payment to ledger",
        "method": "payment_to_ledger",
        "primary_source_id": "mpesa",
        "primary_source_role": "payment_source",
        "comparison_source_id": "csv",
        "comparison_source_role": "ledger",
        "reference_field": "provider_reference",
        "amount_tolerance": "0.00",
        "time_window_minutes": 15,
        "time_zone": "Africa/Nairobi",
        "processing_mode": "manual",
        "exception_severity": "medium",
        "require_manual_review": True,
    }


def test_configuration_test_uses_matching_tenant_source_records():
    result = evaluate_configuration_test(
        _configuration(),
        [
            _transaction("mpesa", "payment-1", "invoice-1", "100.00", "20261013120000"),
        ],
        [
            _transaction("csv", "ledger-1", "invoice-1", "100.00", "2026-10-13T09:00:00Z"),
        ],
    )

    assert result == {
        "status": "passed",
        "primary_records": 1,
        "comparison_records": 1,
        "records_tested": 1,
        "matched_records": 1,
    }


def test_transaction_record_preserves_only_bounded_fields_selected_by_matching_policy():
    transaction = _transaction(
        "mpesa",
        "ledger-1",
        "invoice-1",
        "100.00",
        "2026-10-13T12:00:00Z",
    )
    transaction.raw_payload.update({
        "invoice_id": "INV-204",
        "customer_name": "Acme Holdings Ltd",
        "debtor_name": "x" * 257,
        "api_key": "must not be copied",
        "oversized": "x" * 257,
    })

    record = transaction_record(transaction)

    assert record["invoice_id"] == "INV-204"
    assert record["debtor_name"] == "Acme Holdings Ltd"
    assert "api_key" not in record
    assert "oversized" not in record


def test_configuration_test_fails_without_real_matches():
    result = evaluate_configuration_test(
        _configuration(),
        [
            _transaction("mpesa", "payment-1", "invoice-1", "100.00", "20261013120000"),
        ],
        [
            _transaction("csv", "ledger-1", "invoice-2", "75.00", "2026-10-13T12:00:00Z"),
        ],
    )

    assert result == {
        "status": "failed",
        "primary_records": 1,
        "comparison_records": 1,
        "records_tested": 1,
        "matched_records": 0,
    }


def test_configuration_test_evaluates_every_connected_workflow_and_stream_selection():
    configuration = {
        **_configuration(),
        "workflows": [
            {
                "method": "payment_to_ledger",
                "primary_source_id": "mpesa",
                "comparison_source_id": "csv",
            },
            {
                "method": "payment_to_bank",
                "primary_source_id": "mpesa",
                "comparison_source_id": "bank",
            },
        ],
        "source_streams": {
            "mpesa": ["payments"],
            "csv": ["payments"],
            "bank": ["settlements"],
        },
    }
    payment = _transaction("mpesa", "payment-1", "invoice-1", "100.00", "20261013120000")
    ledger = _transaction("csv", "ledger-1", "invoice-1", "100.00", "2026-10-13T09:00:00Z")
    settlement = _transaction("bank", "settlement-1", "invoice-1", "100.00", "2026-10-13T09:00:00Z")
    payment.raw_payload["stream"] = "payments"
    ledger.raw_payload["stream"] = "payments"
    settlement.raw_payload["stream"] = "settlements"

    result = evaluate_configuration_test(
        configuration,
        source_transactions={
            "mpesa": [payment],
            "csv": [ledger],
            "bank": [settlement],
        },
    )

    assert result["status"] == "passed"
    assert result["matched_records"] == 2
    assert [workflow["status"] for workflow in result["workflow_results"]] == ["passed", "passed"]


def test_configuration_test_does_not_match_records_outside_selected_streams():
    configuration = {
        **_configuration(),
        "source_streams": {
            "mpesa": ["payments"],
            "csv": ["payments"],
        },
    }
    refund = _transaction("mpesa", "refund-1", "invoice-1", "100.00", "20261013120000")
    ledger = _transaction("csv", "ledger-1", "invoice-1", "100.00", "2026-10-13T09:00:00Z")
    refund.raw_payload["stream"] = "refunds"
    ledger.raw_payload["stream"] = "payments"

    result = evaluate_configuration_test(
        configuration,
        source_transactions={"mpesa": [refund], "csv": [ledger]},
    )

    assert result["status"] == "failed"
    assert result["matched_records"] == 0


def test_configuration_validation_accepts_only_connected_supported_workflows():
    configuration = {
        **_configuration(),
        "workflows": [
            {
                "method": "payment_to_ledger",
                "primary_source_id": "mpesa",
                "comparison_source_id": "csv",
            },
            {
                "method": "payment_to_bank",
                "primary_source_id": "mpesa",
                "comparison_source_id": "bank",
            },
        ],
        "source_streams": {
            "mpesa": ["payments", "refunds"],
            "csv": ["payments"],
            "bank": ["settlements"],
        },
    }

    assert validate_reconciliation_configuration(configuration) == configuration
    assert validate_reconciliation_configuration({
        **configuration,
        "workflows": [
            configuration["workflows"][0],
            {
                "method": "pos_to_payment",
                "primary_source_id": "pos",
                "comparison_source_id": "airtel-money",
            },
        ],
    }) is None
    assert validate_reconciliation_configuration({
        **configuration,
        "source_streams": {
            "mpesa": [{"unhashable": "value"}],
            "csv": ["payments"],
            "bank": ["settlements"],
        },
    }) is None


def test_configuration_validation_accepts_ordered_matching_and_guardrail_rules():
    configuration = {
        **_configuration(),
        "matching_passes": [
            {
                "id": "exact",
                "enabled": True,
                "order": 1,
                "primary_field": "provider_reference",
                "comparison_field": "reference",
            },
            {
                "id": "composite",
                "enabled": True,
                "order": 2,
                "signals": ["amount", "phone"],
                "time_window_minutes": 15,
            },
            {
                "id": "fuzzy",
                "enabled": False,
                "order": 3,
                "primary_field": "customer_name",
                "comparison_field": "debtor_name",
                "threshold": 0.85,
            },
        ],
        "exception_routing": "suspense_ledger",
        "fraud_guardrails": {
            "anomaly_detection_enabled": True,
            "velocity_enabled": True,
            "velocity_limit_per_minute": 20,
            "isolation_forest_enabled": True,
        },
    }

    assert validate_reconciliation_configuration(configuration) == configuration


def test_configuration_validation_rejects_unsafe_rule_configuration():
    configuration = {
        **_configuration(),
        "matching_passes": [
            {
                "id": "exact",
                "enabled": True,
                "order": 1,
                "primary_field": "provider_reference",
                "comparison_field": "reference",
            },
            {
                "id": "composite",
                "enabled": True,
                "order": 1,
                "signals": ["amount", "phone"],
                "time_window_minutes": 15,
            },
            {
                "id": "fuzzy",
                "enabled": True,
                "order": 3,
                "primary_field": "customer_name",
                "comparison_field": "debtor_name",
                "threshold": 0.85,
            },
        ],
        "exception_routing": "suspense_ledger",
        "fraud_guardrails": {
            "anomaly_detection_enabled": True,
            "velocity_enabled": True,
            "velocity_limit_per_minute": 20,
            "isolation_forest_enabled": True,
        },
    }

    assert validate_reconciliation_configuration(configuration) is None
    assert validate_reconciliation_configuration({
        **configuration,
        "matching_passes": [
            *configuration["matching_passes"][:2],
            {**configuration["matching_passes"][2], "threshold": 1.5},
        ],
    }) is None
    assert validate_reconciliation_configuration({
        **configuration,
        "fraud_guardrails": {
            **configuration["fraud_guardrails"],
            "velocity_limit_per_minute": True,
        },
    }) is None


def test_source_transaction_lookup_is_scoped_to_tenant_and_provider(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'source-records.db'}")
    Transaction.__table__.create(engine)
    session_factory = sessionmaker(bind=engine)
    with session_factory() as session:
        session.add_all([
            Transaction(
                trans_id="tenant-a-csv",
                tenant_id="tenant-a",
                provider_account_id="csv-account",
                provider="csv",
                idempotency_key="tenant-a-csv-key",
                provider_transaction_id="tenant-a-csv",
                trans_amount=Decimal("10.00"),
                currency="KES",
                msisdn="",
                business_short_code="",
                trans_time="20261013120000",
                raw_payload={"provider_reference": "tenant-a-reference"},
            ),
            Transaction(
                trans_id="tenant-b-csv",
                tenant_id="tenant-b",
                provider_account_id="csv-account",
                provider="csv",
                idempotency_key="tenant-b-csv-key",
                provider_transaction_id="tenant-b-csv",
                trans_amount=Decimal("10.00"),
                currency="KES",
                msisdn="",
                business_short_code="",
                trans_time="20261013120000",
                raw_payload={"provider_reference": "tenant-b-reference"},
            ),
            Transaction(
                trans_id="tenant-a-bank",
                tenant_id="tenant-a",
                provider_account_id="bank-account",
                provider="bank",
                idempotency_key="tenant-a-bank-key",
                provider_transaction_id="tenant-a-bank",
                trans_amount=Decimal("10.00"),
                currency="KES",
                msisdn="",
                business_short_code="",
                trans_time="20261013120000",
                raw_payload={"provider_reference": "tenant-a-reference"},
            ),
        ])
        session.commit()

        rows = fetch_source_transactions(session, "tenant-a", "csv")

    assert [row.trans_id for row in rows] == ["tenant-a-csv"]
    engine.dispose()


def test_transaction_source_query_respects_active_workflows_and_streams(tmp_path):
    from transaction_routes import _configured_source_filter

    engine = create_engine(f"sqlite:///{tmp_path / 'configured-transaction-sources.db'}")
    ReconciliationConfiguration.__table__.create(engine)
    Transaction.__table__.create(engine)
    session_factory = sessionmaker(bind=engine)
    with session_factory() as session:
        session.add(ReconciliationConfiguration(
            tenant_id="tenant-a",
            version=1,
            configuration={
                **_configuration(),
                "source_streams": {
                    "mpesa": ["payments"],
                    "csv": ["refunds"],
                },
            },
            is_active=True,
            created_by="test-user",
        ))
        for provider, transaction_id, stream in (
            ("mpesa", "mpesa-payment", "payments"),
            ("mpesa", "mpesa-refund", "refund"),
            ("csv", "csv-refund", "refund"),
            ("csv", "csv-payment", "payments"),
            ("airtel-money", "unselected-provider", "payments"),
        ):
            session.add(Transaction(
                id=transaction_id,
                trans_id=transaction_id,
                tenant_id="tenant-a",
                provider_account_id=f"{provider}-account",
                provider=provider,
                idempotency_key=f"{transaction_id}-key",
                provider_transaction_id=transaction_id,
                trans_amount=Decimal("10.00"),
                currency="KES",
                msisdn="254700000000",
                business_short_code="123456",
                trans_time="20261013120000",
                raw_payload={"stream": stream},
            ))
        session.commit()

        rows = session.query(Transaction).filter(
            _configured_source_filter(session, "tenant-a")
        ).order_by(Transaction.id.asc()).all()

    assert [row.trans_id for row in rows] == ["csv-refund", "mpesa-payment"]
    engine.dispose()
