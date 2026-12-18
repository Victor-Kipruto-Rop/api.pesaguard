import hashlib
import json
import os
from datetime import datetime, timezone
from decimal import Decimal

from flask import Flask
import pytest
import sqlalchemy as sa
from sqlalchemy.orm import sessionmaker

from pesaguard.modules.developer_finance.import_settlement import import_evidence
from pesaguard.modules.developer_finance.routes import BINDINGS_ENV, PREFIX, create_finance_blueprint
from pesaguard_backend_pipeline.models import (
    Base, DeveloperSettlementEvidence, Discrepancy, ExpectedLedgerEntry, ExpectedPaymentAllocation,
    MpesaCallbackInboxEvent, Organization, ReconciliationMatch, TenantRecord, Transaction,
)
from pesaguard_backend_pipeline.workflow_models import ReconciliationBatchRunItem, TenantWorkflowRecord

ORG = "12345678-1234-1234-1234-123456789abc"
OTHER_ORG = "12345678-1234-1234-1234-123456789abd"
TOKEN = "a" * 64
OTHER_TOKEN = "b" * 64
NOW = datetime(2026, 12, 18, tzinfo=timezone.utc)
CSV_HEADER = b"transaction_id,settlement_reference,amount,currency,settled_at\n"


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


@pytest.fixture
def test_finance(monkeypatch):
    url = sa.engine.make_url(os.getenv("PG_FINANCE_ISOLATED_TEST_URL", "sqlite://"))
    if url.get_backend_name() != "sqlite":
        assert url.host == "127.0.0.1" and url.database == "pesaguard_finance_test"
    engine = sa.create_engine(url)
    assert not sa.inspect(engine).get_table_names(), "Finance fixture requires an empty isolated database"
    # A disposable database, never a service database.
    tables = [m.__table__ for m in (
        TenantRecord, Organization, Transaction, MpesaCallbackInboxEvent, TenantWorkflowRecord,
        ReconciliationBatchRunItem, ReconciliationMatch, Discrepancy, ExpectedLedgerEntry,
        ExpectedPaymentAllocation, DeveloperSettlementEvidence,
    )]
    for table in tables:
        for fk in table.foreign_keys:
            if fk.column.table not in tables:
                tables.append(fk.column.table)
    Base.metadata.create_all(engine, tables=tables)
    session = sessionmaker(engine)
    with session.begin() as db:
        for tenant in ("tenant-a", "tenant-b"):
            db.add(TenantRecord(tenant_id=tenant, platform_id="platform", name=tenant, slug=tenant, status="active"))
        for org, tenant in (("core-a", "tenant-a"), ("not-mapped", "tenant-a"), ("core-b", "tenant-b")):
            db.add(Organization(id=org, tenant_id=tenant, name=org, slug=org, status="active"))
        db.flush()
        for key, tenant, org, env in (
            ("tx-a", "tenant-a", "core-a", "production"),
            ("tx-z", "tenant-a", "core-a", "production"),
            ("tx-sandbox", "tenant-a", "core-a", "sandbox"),
            ("tx-unmapped", "tenant-a", "not-mapped", "production"),
            ("tx-b", "tenant-b", "core-b", "production"),
            ("tx-no-receipt", "tenant-a", "core-a", None),
        ):
            tr = Transaction(id=key, tenant_id=tenant, organization_id=org,
                             provider="mpesa", provider_account_id=f"{org}-{env}", trans_id=f"receipt-{key}",
                             provider_transaction_id=f"receipt-{key}", trans_amount=Decimal("100.00"), currency="KES",
                             msisdn="PRIVATE_PHONE", business_short_code="100001", trans_time="20261218000000",
                             raw_payload={"private": "PRIVATE_PROVIDER_PAYLOAD"})
            db.add(tr)
            db.flush()
            if env:
                db.add(MpesaCallbackInboxEvent(
                    tenant_id=tenant, organization_id=org, integration_id=f"{org}-{env}", environment=env,
                    provider_account_scope=f"{env}:{org}-{env}", provider_transaction_id=f"receipt-{key}",
                    payload_hash=digest(key), payload_ciphertext="PRIVATE_RAW", status="processed",
                    received_at=NOW, processed_at=NOW, attempt_count=1,
                ))
            db.add(ReconciliationMatch(
                id=f"match-{key}", tenant_id=tenant, transaction_id=tr.trans_id, transaction_record_id=key,
                matched_record={"private": "PRIVATE_MATCH_PAYLOAD"}, match_score=1,
                match_timestamp=NOW, engine_version="test", status="MATCHED", processing_latency_ms=0,
            ))
            db.add(Discrepancy(
                id=f"exception-{key}", tenant_id=tenant, trans_id=tr.trans_id, source_type="transaction",
                source_transaction_id=key, anomaly_type="amount_mismatch", status="needs_review", severity="warning",
                details="PRIVATE_EXCEPTION_NOTE", detected_at=NOW,
            ))
        db.add(ExpectedLedgerEntry(
            id="ledger-a", tenant_id="tenant-a", organization_id="core-a", row_number=1,
            expected_reference="expected-a", expected_reference_normalized="expected-a", expected_amount=90,
            currency="KES", expected_at=NOW, due_at=NOW.date(), source_type="manual",
        ))
        db.flush()
        db.add(ExpectedPaymentAllocation(
            tenant_id="tenant-a", organization_id="core-a", expected_payment_id="ledger-a",
            transaction_id="tx-a", transaction_reference="receipt-tx-a", allocated_amount=90,
            currency="KES", created_by="fixture-owner",
        ))
        for run_id, transactions in (("production-run", ("tx-a",)), ("mixed-run", ("tx-a", "tx-sandbox"))):
            db.add(TenantWorkflowRecord(id=run_id, tenant_id="tenant-a", organization_id="core-a",
                                        domain="reconciliation_run", title=run_id, status="completed",
                                        created_by="fixture", updated_by="fixture"))
            db.flush()
            for key in transactions:
                db.add(ReconciliationBatchRunItem(id=f"{run_id}-{key}", tenant_id="tenant-a", run_id=run_id,
                                                  transaction_id=key, status="completed"))
            db.add(Discrepancy(
                id=f"exception-{run_id}", tenant_id="tenant-a", trans_id=run_id, source_type="reconciliation",
                source_reconciliation_run_id=run_id, anomaly_type="run_mismatch", status="needs_review",
                severity="warning", detected_at=NOW,
            ))
    monkeypatch.setenv(BINDINGS_ENV, json.dumps({
        ORG: {"tenant_id": "tenant-a", "core_organization_id": "core-a", "token_sha256": digest(TOKEN)},
        OTHER_ORG: {"tenant_id": "tenant-b", "core_organization_id": "core-b", "token_sha256": digest(OTHER_TOKEN)},
    }))
    app = Flask(__name__)
    app.register_blueprint(create_finance_blueprint(session))
    yield app.test_client(), session
    Base.metadata.drop_all(engine, tables=tables)
    engine.dispose()


def call(client, dataset="availability", *, tenant="tenant-a", org=ORG, token=TOKEN, limit=100, offset=0):
    params = {"tenant_id": tenant, "organization_id": org}
    if dataset != "availability":
        params.update(limit=limit, offset=offset)
    return client.get(f"{PREFIX}/{dataset}", query_string=params,
                      headers={"Authorization": f"Bearer {token}"} if token else {})


def test_exact_two_sided_binding_and_live_status(test_finance, monkeypatch):
    client, session = test_finance
    assert call(client).json == {"available": True}
    for kwargs in ({"tenant": "tenant-b"}, {"org": OTHER_ORG}, {"token": OTHER_TOKEN}, {"token": None},
                   {"org": OTHER_ORG, "tenant": "tenant-b"}):
        assert call(client, **kwargs).status_code == 404
    with session.begin() as db:
        org = db.get(Organization, "core-a")
        org.status = "suspended"
    assert call(client).status_code == 404
    monkeypatch.delenv(BINDINGS_ENV)
    assert call(client).status_code == 404


def test_read_projections_only_for_proven_production(test_finance):
    client, _ = test_finance
    response = call(client, "reconciliation", limit=1)
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    assert response.json["hasMore"] is True
    assert response.json["items"] == [{
        "id": "match-tx-z", "reference": "receipt-tx-z", "status": "MATCHED",
        "matchedAt": NOW.isoformat(), "score": "1.0000",
    }]
    assert call(client, "reconciliation", limit=1, offset=1).json["items"][0]["id"] == "match-tx-a"
    assert call(client, "reconciliation", limit=1, offset=2).json["items"] == []
    exceptions = call(client, "exceptions")
    assert {item["id"] for item in exceptions.json["items"]} == {
        "exception-tx-a", "exception-tx-z", "exception-production-run",
    }
    assert b"PRIVATE" not in response.data + exceptions.data
    assert call(client, "reconciliation", limit=1001).status_code == 400
    assert call(client, "reconciliation", offset=-1).status_code == 400


def test_settlement_intake_and_real_differences(test_finance):
    client, session = test_finance
    assert call(client, "three-way-match").json["items"] == []
    evidence = CSV_HEADER + b"tx-a,statement-row-42,95.25,KES,2026-12-17T13:00:00+00:00\n"
    with session.begin() as db:
        assert import_evidence(db, evidence, tenant="tenant-a", organization="core-a",
                               actor="fixture-operator", change_ref="CHANGE-1", now=NOW) == 1
        row = db.scalar(sa.select(DeveloperSettlementEvidence))
        assert row.authorized_by == "fixture-operator" and row.source_sha256 == hashlib.sha256(evidence).hexdigest()
    response = call(client, "three-way-match")
    item, = response.json["items"]
    assert item["status"] == "MISMATCH"
    assert item["providerAmount"] == "100.00"
    assert item["ledgerAmount"] == "90.00"
    assert item["settlementAmount"] == "95.25"
    assert item["providerLedgerDelta"] == "10.00"
    assert item["providerSettlementDelta"] == "4.75"
    assert b"statement-row" not in response.data
    assert call(client, "three-way-match", tenant="tenant-b", org=OTHER_ORG, token=OTHER_TOKEN).json["items"] == []


@pytest.mark.parametrize("row", [
    b"tx-sandbox,statement-s,95.25,KES,2026-12-17T13:00:00+00:00\n",
    b"tx-unmapped,statement-u,95.25,KES,2026-12-17T13:00:00+00:00\n",
    b"tx-b,statement-b,95.25,KES,2026-12-17T13:00:00+00:00\n",
    b"tx-a,statement-a,95.25,USD,2026-12-17T13:00:00+00:00\n",
    b"tx-a,statement-a,-95.25,KES,2026-12-17T13:00:00+00:00\n",
    b"tx-a,statement-a,95.25,KES,2026-12-17T13:00:00\n",
])
def test_intake_rejects_unverified_or_invalid_records_atomically(test_finance, row):
    _, session = test_finance
    with pytest.raises(ValueError), session.begin() as db:
        import_evidence(db, CSV_HEADER + row, tenant="tenant-a", organization="core-a",
                        actor="fixture-operator", change_ref="CHANGE-1", now=NOW)
    with session() as db:
        assert db.scalar(sa.select(sa.func.count()).select_from(DeveloperSettlementEvidence)) == 0


def test_live_flask_mount_route_uses_bridge_credential_without_weakening_api_auth(test_finance, monkeypatch):
    from pesaguard_backend_pipeline.api import dashboard_app

    _, session = test_finance
    monkeypatch.setattr(dashboard_app, "SessionLocal", lambda **unused: session())
    monkeypatch.setattr(dashboard_app, "_api_auth_required", lambda: True)
    monkeypatch.setattr(dashboard_app, "dev_auth_bypass_active_for_request", lambda: False)
    monkeypatch.setattr(dashboard_app.api_rate_limiter, "is_allowed", lambda *args: (True, {}))
    with dashboard_app.app.test_client() as client:
        assert call(client).json == {"available": True}
        assert call(client, "reconciliation", token=None).status_code == 404
        assert client.get("/api/v1/transactions").status_code == 401
        dead = client.get(f"{PREFIX}/reconciliation", query_string=[
            ("tenant_id", "tenant-a"), ("organization_id", ORG), ("limit", "1"),
            ("limit", "2"), ("offset", "0"),
        ], headers={"Authorization": f"Bearer {TOKEN}"})
        assert dead.status_code == 400
