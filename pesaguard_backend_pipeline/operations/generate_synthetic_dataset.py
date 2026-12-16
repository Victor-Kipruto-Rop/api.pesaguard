"""Generate a bounded synthetic PesaGuard staging dataset."""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
BACKEND = Path(__file__).resolve().parents[1]
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

from pesaguard.infrastructure.database import create_database_engine, create_session_factory

from environment import runtime_environment
from models import (
    Base,
    Discrepancy,
    DiscrepancyEvent,
    ExpectedLedgerEntry,
    FraudRiskAssessment,
    ImportJob,
    InternalRecord,
    Organization,
    ProcessedTransaction,
    ReconciliationMatch,
    ReconciliationOutbox,
    Report,
    Transaction,
    UserAccount,
)
from workflow_models import TenantWorkflowRecord


TENANT_ID = "synthetic-tenant"
ORGANIZATION_ID = "org-synthetic"
SHORTCODE = "600001"


def build_dataset(session_factory):
    now = datetime.now(timezone.utc)
    with session_factory() as session:
        session.merge(
            Organization(
                id=ORGANIZATION_ID,
                tenant_id=TENANT_ID,
                name="Synthetic Merchant",
                slug="synthetic-merchant",
                onboarding_method="SELF_SERVICE",
                status="active",
                settings={"synthetic": True},
            )
        )
        session.merge(
            UserAccount(
                id="user-synthetic-admin",
                tenant_id=TENANT_ID,
                username="synthetic-admin",
                email="synthetic-admin@example.test",
                roles=["owner"],
                permissions=[],
                attributes={"synthetic": True},
                status="active",
            )
        )

        transactions = []
        processed = []
        matches = []
        discrepancies = []
        for index in range(1, 51):
            transaction_id = f"SYNTH-{index:04d}"
            amount = Decimal("100.00") + Decimal(index)
            status = "RECONCILED" if index <= 36 else "RECEIVED"
            lifecycle_stage = "STORED" if index <= 36 else "VALIDATED"
            trans_time = (now - timedelta(minutes=index * 3)).strftime("%Y%m%d%H%M%S")
            transaction = Transaction(
                id=f"txn_synthetic_{index:04d}",
                trans_id=transaction_id,
                tenant_id=TENANT_ID,
                organization_id=ORGANIZATION_ID,
                provider_account_id=SHORTCODE,
                provider="mpesa",
                idempotency_key=f"synthetic:transid:{transaction_id}",
                provider_transaction_id=transaction_id,
                external_reference=f"ledger-synthetic-{index:04d}",
                trans_amount=amount,
                currency="KES",
                msisdn=f"254700{index:06d}",
                business_short_code=SHORTCODE,
                trans_time=trans_time,
                raw_payload={
                    "TransID": transaction_id,
                    "TransAmount": str(amount),
                    "MSISDN": f"254700{index:06d}",
                    "BusinessShortCode": SHORTCODE,
                    "TransTime": trans_time,
                    "synthetic": True,
                },
                status=status,
                lifecycle_stage=lifecycle_stage,
            )
            transactions.append(transaction)
            processed.append(
                ProcessedTransaction(
                    id=f"processed_synthetic_{index:04d}",
                    daraja_trans_id=transaction_id,
                    tenant_id=TENANT_ID,
                    provider_account_id=SHORTCODE,
                    status="stored",
                    reconciliation_status="completed" if index <= 36 else "pending",
                    reconciliation_attempts=1,
                    reconciliation_completed_at=now if index <= 36 else None,
                    received_at=now - timedelta(minutes=index * 3),
                    signature_verified=True,
                )
            )
            if index <= 36:
                matches.append(
                    ReconciliationMatch(
                        id=f"match_synthetic_{index:04d}",
                        tenant_id=TENANT_ID,
                        transaction_id=transaction_id,
                        matched_record={
                            "internal_ref": f"ledger-synthetic-{index:04d}",
                            "synthetic": True,
                        },
                        matching_rules=["reference_exact", "amount_exact", "phone_exact"],
                        match_score=Decimal("1.0000"),
                        match_timestamp=now - timedelta(minutes=index * 3),
                        engine_version="synthetic-v1",
                        status="MATCHED",
                        processing_latency_ms=Decimal("1.000"),
                    )
                )

            if index in {37, 38, 39, 40, 41, 42}:
                anomaly = {
                    37: ("missing_payment", "critical", "needs_review"),
                    38: ("amount_mismatch", "warning", "needs_review"),
                    39: ("duplicate", "warning", "needs_review"),
                    40: ("late_arriving_event", "info", "reviewed"),
                    41: ("missing_payment", "critical", "escalated"),
                    42: ("amount_mismatch", "warning", "resolved"),
                }[index]
                discrepancy = Discrepancy(
                    id=f"synthetic-discrepancy-{index:04d}",
                    trans_id=transaction_id,
                    tenant_id=TENANT_ID,
                    source_type="transaction",
                    source_transaction_id=transaction.id,
                    anomaly_type=anomaly[0],
                    status=anomaly[2],
                    severity=anomaly[1],
                    details=json.dumps({"synthetic": True, "transaction_id": transaction_id}),
                    resolved=anomaly[2] in {"resolved", "closed"},
                    detected_at=now - timedelta(minutes=index),
                )
                discrepancies.append(discrepancy)
                session.add(
                    DiscrepancyEvent(
                        id=f"synthetic-event-{index:04d}",
                        tenant_id=TENANT_ID,
                        discrepancy_id=discrepancy.id,
                        event_key=f"synthetic-event-key-{index:04d}",
                        from_state=None,
                        to_state=anomaly[2],
                        actor="synthetic-admin",
                        reason=anomaly[0],
                        details={"synthetic": True},
                    )
                )

        session.merge(
            ImportJob(
                id="imp-synthetic-001",
                tenant_id=TENANT_ID,
                organization_id=ORGANIZATION_ID,
                source="expected_ledger",
                filename="synthetic-ledger.csv",
                file_format="csv",
                object_key=f"tenant={TENANT_ID}/source=expected-ledger/year=2026/month=11/day=24/imp-synthetic-001/synthetic-ledger.csv",
                idempotency_key="synthetic-import-key",
                content_sha256="0" * 64,
                records_received=50,
                records_valid=50,
                records_failed=0,
                status="completed",
                error_summary=[],
                created_at=now,
            )
        )
        for index in range(1, 51):
            amount = Decimal("100.00") + Decimal(index)
            session.merge(
                InternalRecord(
                    internal_ref=f"ledger-synthetic-{index:04d}",
                    tenant_id=TENANT_ID,
                    amount=amount,
                    phone_number=f"254700{index:06d}",
                    status="pending",
                    synced_at=now - timedelta(minutes=index * 3),
                )
            )
            session.merge(
                ExpectedLedgerEntry(
                    id=f"expected_synthetic_{index:04d}",
                    tenant_id=TENANT_ID,
                    organization_id=ORGANIZATION_ID,
                    import_id="imp-synthetic-001",
                    row_number=index,
                    expected_reference=f"ledger-synthetic-{index:04d}",
                    expected_reference_normalized=f"LEDGER-SYNTHETIC-{index:04d}",
                    expected_amount=amount,
                    currency="KES",
                    payer_phone=f"254700{index:06d}",
                    expected_at=now - timedelta(minutes=index * 3),
                    due_at=(now - timedelta(minutes=index * 3)).date(),
                )
            )

        session.add_all(transactions)
        session.add_all(processed)
        session.add_all(matches)
        session.add_all(discrepancies)

        for index in range(1, 7):
            session.merge(
                FraudRiskAssessment(
                    id=f"risk-synthetic-{index}",
                    tenant_id=TENANT_ID,
                    transaction_id=f"SYNTH-{index:04d}",
                    risk_score=Decimal("0.1000"),
                    risk_level="LOW",
                    action="allow",
                    reason_codes=["synthetic_case"],
                    model_version="synthetic-v1",
                    rules_triggered=["synthetic_rule"],
                    features={"synthetic": True},
                )
            )

        session.merge(
            Report(
                id="report-synthetic-daily",
                tenant_id=TENANT_ID,
                report_type="daily",
                period_start=now - timedelta(days=1),
                period_end=now,
                content={"synthetic": True, "transaction_count": 50, "matched_count": 36},
                status="generated",
            )
        )
        session.merge(
            TenantWorkflowRecord(
                id="wf-synthetic-matching-rule",
                tenant_id=TENANT_ID,
                domain="matching_rule",
                status="open",
                title="Synthetic exact matching rule",
                description="Synthetic test rule",
                payload={
                    "currency": "KES",
                    "provider_account_id": SHORTCODE,
                    "amount_tolerance": "0.5",
                    "time_window_minutes": 15,
                },
                created_by="synthetic-admin",
                updated_by="synthetic-admin",
                version=1,
            )
        )
        session.merge(
            TenantWorkflowRecord(
                id="wf-synthetic-schedule",
                tenant_id=TENANT_ID,
                domain="scheduled_reconciliation",
                status="scheduled",
                title="Synthetic daily reconciliation",
                payload={
                    "cadence": "daily",
                    "timezone": "Africa/Nairobi",
                    "enabled": True,
                    "next_run_at": (now + timedelta(days=1)).isoformat(),
                },
                created_by="synthetic-admin",
                updated_by="synthetic-admin",
                version=1,
            )
        )
        session.commit()


def main() -> int:
    if os.getenv("PESAGUARD_SYNTHETIC_DATA") != "1":
        raise RuntimeError("Set PESAGUARD_SYNTHETIC_DATA=1 to generate synthetic data")
    if runtime_environment() not in {"test", "staging"}:
        raise RuntimeError("Synthetic data generation is allowed only in test or staging")
    database_url = os.getenv("DATABASE_URL", "").strip()
    if not database_url:
        raise RuntimeError("DATABASE_URL must explicitly target the disposable test database")

    engine = create_database_engine(
        database_url,
        pool_pre_ping=True,
        sqlite_pool_mode="sqlalchemy_default",
    )
    try:
        Base.metadata.create_all(engine)
        build_dataset(create_session_factory(engine, expire_on_commit=False))
        print(json.dumps({
            "tenant_id": TENANT_ID,
            "transactions": 50,
            "matches": 36,
            "discrepancies": 6,
            "expected_ledger_rows": 50,
            "synthetic": True,
        }, sort_keys=True))
        return 0
    finally:
        engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
