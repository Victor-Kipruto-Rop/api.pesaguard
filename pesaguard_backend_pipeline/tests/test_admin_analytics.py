from datetime import UTC, datetime, timedelta
from decimal import Decimal

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from pesaguard.modules.platform_admin.analytics import processing_metrics, transaction_summary
from pesaguard_backend_pipeline.models import Base, Transaction, ReconciliationMatch, ImportJob

NOW = datetime(2026, 12, 7, 12, tzinfo=UTC)


@pytest.fixture
def session():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        yield session
    engine.dispose()


def transaction(id, amount, status, date, currency="KES", tenant="a"):
    return Transaction(id=id, trans_id=id, tenant_id=tenant, organization_id=f"org-{tenant}",
        provider_account_id=f"provider-{tenant}", trans_amount=Decimal(amount), currency=currency,
        msisdn="redacted-test", business_short_code="123456", trans_time=date.isoformat(),
        raw_payload={}, status=status, created_at=date)


def test_overview_aggregates_exact_currency_amounts_and_utc_daily_states(session):
    session.add_all([
        transaction("a", "0.10", "RECONCILED", NOW),
        transaction("b", "0.20", "FAILED", NOW, tenant="b"),
        transaction("c", "4.50", "RECEIVED", NOW - timedelta(days=1), "USD"),
        transaction("old", "10.00", "REJECTED", NOW - timedelta(days=31)),
    ])
    session.commit()
    result = transaction_summary(session, NOW)
    assert result["total"] == 4
    assert result["today"] == 2
    assert result["recent_30_days"] == 3
    assert result["amount_by_currency"] == {"KES": "10.30", "USD": "4.50"}
    assert result["successful_total"] == 1
    assert result["failed_total"] == 2
    assert len(result["trend"]) == 30
    assert result["trend"][-1] == {"timestamp": "2026-12-07T00:00:00+00:00", "successful": 1, "failed": 1, "pending": 0}
    assert result["trend"][-2]["pending"] == 1
    assert result["payment_methods"] == {"mpesa": 3}


def test_empty_metrics_distinguish_no_measurements_from_zero_latency(session):
    result = processing_metrics(session, NOW, 7)
    assert result["reconciliation"] == {"records": 0, "average_ms": None, "maximum_ms": None, "outcomes": {}}
    assert result["imports"] == {}
    assert len(transaction_summary(session, NOW)["trend"]) == 30


def test_processing_metrics_use_persisted_latency_and_bounded_window(session):
    for id, latency, age in [("a", "1.200", 0), ("b", "2.400", 1), ("old", "999.000", 20)]:
        session.add(ReconciliationMatch(id=id, tenant_id="a", transaction_id=id, match_score=Decimal("1"),
            match_timestamp=NOW, engine_version="test", status="MATCHED", processing_latency_ms=Decimal(latency),
            created_at=NOW - timedelta(days=age)))
    session.add(ImportJob(id="job", tenant_id="a", source="csv", filename="test.csv", file_format="csv",
        object_key="test/job", status="failed", created_at=NOW))
    session.commit()
    result = processing_metrics(session, NOW, 7)
    assert result["reconciliation"] == {"records": 2, "average_ms": "1.800", "maximum_ms": "2.400", "outcomes": {"MATCHED": 2}}
    assert result["imports"] == {"failed": 1}
