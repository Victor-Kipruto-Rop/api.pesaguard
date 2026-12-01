from __future__ import annotations

import importlib
import io
from dataclasses import replace
from datetime import UTC

import pytest


def test_legacy_transaction_routes_use_transaction_module():
    legacy = importlib.import_module("transaction_routes")
    transaction_module = importlib.import_module(
        "pesaguard.modules.transactions.presentation.routes"
    )
    assert (
        legacy.create_transaction_blueprint
        is transaction_module.create_transaction_blueprint
    )


@pytest.fixture()
def dashboard_api(tmp_path, monkeypatch):
    database_url = f"sqlite:///{tmp_path / 'transactions.db'}"
    monkeypatch.setenv("DATABASE_URL", database_url)
    monkeypatch.setenv("PESAGUARD_API_AUTH_REQUIRED", "0")
    monkeypatch.setenv("JWT_SECRET_KEY", "transaction-route-test-secret-0123456789")

    dashboard = importlib.reload(importlib.import_module("api.dashboard_app"))
    dashboard.Base.metadata.create_all(dashboard.primary_engine)
    from auth_rbac import _RevocationBase

    _RevocationBase.metadata.create_all(dashboard.primary_engine)
    dashboard.transaction_event_store._ensure_ready()
    yield dashboard
    dashboard.primary_engine.dispose()
    dashboard.transaction_event_store.engine.dispose()


def _transaction_payload(transaction_id: str) -> dict[str, str]:
    return {
        "provider_transaction_id": transaction_id,
        "provider_account_id": "600000",
        "provider": "mpesa",
        "TransAmount": "25.00",
        "Currency": "KES",
        "MSISDN": "254700000000",
        "TransTime": "20260913120000",
    }


def _create(client, tenant_id: str, transaction_id: str, idempotency_key: str):
    return client.post(
        "/api/v1/transactions",
        headers={"Idempotency-Key": idempotency_key, "X-Tenant-ID": tenant_id},
        json=_transaction_payload(transaction_id),
    )


def test_canonical_asgi_mount_exposes_transaction_endpoint(dashboard_api, monkeypatch):
    from fastapi.testclient import TestClient

    canonical = importlib.reload(importlib.import_module("pesaguard_backend_pipeline.fastapi_app"))
    response = TestClient(canonical.app).post(
        "/api/v1/transactions",
        headers={"X-Tenant-ID": "tenant-a"},
        json={},
    )

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_request"


def test_dashboard_transaction_routes_are_tenant_scoped_and_idempotent(dashboard_api):
    client = dashboard_api.app.test_client()

    first = _create(client, "tenant-a", "route-tx-a", "route-key-a")
    replay = _create(client, "tenant-a", "route-tx-a", "route-key-a")
    other_tenant = _create(client, "tenant-b", "route-tx-b", "route-key-b")

    assert first.status_code == 200
    assert first.json["duplicate"] is False
    assert replay.status_code == 200
    assert replay.json["duplicate"] is True
    assert other_tenant.status_code == 200

    with dashboard_api.transaction_event_store.Session() as session:
        tenant_a_transaction = session.query(dashboard_api.Transaction).filter_by(
            tenant_id="tenant-a",
            trans_id="route-tx-a",
        ).one()

    transaction_id = tenant_a_transaction.id
    detail = client.get(f"/api/v1/transactions/{transaction_id}", headers={"X-Tenant-ID": "tenant-a"})
    status = client.get(f"/api/v1/transactions/{transaction_id}/status", headers={"X-Tenant-ID": "tenant-a"})
    hidden_detail = client.get(f"/api/v1/transactions/{transaction_id}", headers={"X-Tenant-ID": "tenant-b"})
    results = client.get("/api/v1/transactions/search?per_page=1", headers={"X-Tenant-ID": "tenant-a"})

    assert detail.status_code == 200
    assert detail.json["id"] == transaction_id
    assert detail.json["tenant_id"] == "tenant-a"
    assert status.status_code == 200
    assert status.json["transaction_id"] == transaction_id
    assert hidden_detail.status_code == 404
    assert results.status_code == 200
    assert results.json["total"] == 1
    assert len(results.json["items"]) == 1
    assert results.json["items"][0]["tenant_id"] == "tenant-a"


@pytest.mark.parametrize(
    ("query", "error"),
    [
        ("?page=0", "invalid_pagination"),
        ("?per_page=101", "invalid_pagination"),
        ("?sort=tenant_id:asc", "invalid_sort"),
        ("?status=SETTLED", "invalid_status_filter"),
    ],
)
def test_transaction_search_rejects_invalid_query_parameters(dashboard_api, query, error):
    response = dashboard_api.app.test_client().get(
        f"/api/v1/transactions/search{query}",
        headers={"X-Tenant-ID": "tenant-a"},
    )

    assert response.status_code == 400
    assert response.json["error"] == error


def test_reconciliation_request_is_idempotent_and_tenant_scoped(dashboard_api, monkeypatch):
    import background_tasks

    enqueued = []

    def enqueue(tenant_id, transaction_id, idempotency_key):
        enqueued.append((tenant_id, transaction_id, idempotency_key))
        return {"status": "queued", "job_id": "reconciliation-test-job", "queue": "test"}

    monkeypatch.setattr(background_tasks, "enqueue_reconciliation_request", enqueue)
    client = dashboard_api.app.test_client()
    created = _create(client, "tenant-a", "recon-request-tx", "create-recon-tx")
    second_created = _create(client, "tenant-a", "recon-request-tx-2", "create-recon-tx-2")
    assert created.status_code == 200
    assert second_created.status_code == 200
    with dashboard_api.transaction_event_store.Session() as session:
        transaction = session.query(dashboard_api.Transaction).filter_by(
            tenant_id="tenant-a",
            trans_id="recon-request-tx",
        ).one()
        transaction_id = transaction.id
        other_transaction = session.query(dashboard_api.Transaction).filter_by(
            tenant_id="tenant-a",
            trans_id="recon-request-tx-2",
        ).one()
        other_transaction_id = other_transaction.id

    headers = {"X-Tenant-ID": "tenant-a", "Idempotency-Key": "recon-request-key"}
    body = {"transaction_id": transaction_id}
    first = client.post("/api/v1/reconciliation/requests", headers=headers, json=body)
    replay = client.post("/api/v1/reconciliation/requests", headers=headers, json=body)
    conflict = client.post(
        "/api/v1/reconciliation/requests",
        headers={"X-Tenant-ID": "tenant-a", "Idempotency-Key": "recon-request-key"},
        json={"transaction_id": other_transaction_id},
    )
    hidden = client.post(
        "/api/v1/reconciliation/requests",
        headers={"X-Tenant-ID": "tenant-b", "Idempotency-Key": "other-tenant-key"},
        json=body,
    )
    forced = client.post(
        "/api/v1/reconciliation/requests",
        headers={"X-Tenant-ID": "tenant-a", "Idempotency-Key": "recon-force-key"},
        json={"transaction_id": transaction_id, "force": True},
    )

    assert first.status_code == replay.status_code == 202
    assert first.json["job_id"] == replay.json["job_id"] == "reconciliation-test-job"
    assert enqueued == [("tenant-a", transaction_id, "recon-request-key")] * 2
    assert conflict.status_code == 409
    assert conflict.json["error"] == "idempotency_conflict"
    assert hidden.status_code == 404
    assert forced.status_code == 409
    assert forced.json["error"] == "force_reconciliation_unsupported"
    assert len(enqueued) == 2
    status = client.get(
        f"/api/v1/reconciliation/{transaction_id}",
        headers={"X-Tenant-ID": "tenant-a"},
    )
    assert status.status_code == 200
    assert status.json["transaction_id"] == transaction_id
    assert status.json["status"] == "pending"
    assert status.json["history"]


def test_fraud_analysis_persists_and_replays_idempotently(dashboard_api):
    client = dashboard_api.app.test_client()
    created = _create(client, "tenant-risk", "risk-analysis-tx", "create-risk-tx")
    assert created.status_code == 200
    with dashboard_api.transaction_event_store.Session() as session:
        transaction = session.query(dashboard_api.Transaction).filter_by(
            tenant_id="tenant-risk",
            trans_id="risk-analysis-tx",
        ).one()
        transaction_id = transaction.id

    headers = {"X-Tenant-ID": "tenant-risk", "Idempotency-Key": "risk-analysis-key"}
    payload = {"transaction_id": transaction_id}
    first = client.post("/api/v1/fraud/analyse", headers=headers, json=payload)
    replay = client.post("/api/v1/fraud/analyse", headers=headers, json=payload)
    assert first.status_code == replay.status_code == 200
    assert first.json == replay.json
    assert first.json["transaction_id"] == transaction_id
    assert 0 <= first.json["risk_score"] <= 1

    retrieved = client.get(
        f"/api/v1/fraud/{transaction_id}",
        headers={"X-Tenant-ID": "tenant-risk"},
    )
    assert retrieved.status_code == 200
    assert retrieved.json == first.json

    invalid_features = client.post(
        "/api/v1/fraud/analyse",
        headers={"X-Tenant-ID": "tenant-risk", "Idempotency-Key": "risk-analysis-override"},
        json={"transaction_id": transaction_id, "features": {"risk_score": 0}},
    )
    assert invalid_features.status_code == 400
    assert invalid_features.json["error"] == "invalid_features"


def test_versioned_auth_aliases_are_registered(dashboard_api):
    from fastapi.testclient import TestClient

    canonical = importlib.reload(importlib.import_module("pesaguard_backend_pipeline.fastapi_app"))
    client = TestClient(canonical.app)

    login = client.post("/api/v1/auth/login", json={})
    refresh = client.post("/api/v1/auth/refresh", json={})

    assert login.status_code == 401
    assert login.json()["error"] in {"invalid_credentials", "mfa_required"}
    assert refresh.status_code == 401
    assert refresh.json()["error"]["code"].lower() == "session_expired"

def test_dashboard_overview_returns_persisted_metrics_for_current_tenant_only(dashboard_api, monkeypatch):
    dashboard = dashboard_api
    client = dashboard.app.test_client()
    monkeypatch.setattr(
        dashboard,
        "runtime_config",
        replace(dashboard.runtime_config, tenant_id="tenant-a"),
    )

    assert _create(client, "tenant-a", "overview-tx-a", "overview-key-a").status_code == 200
    assert _create(client, "tenant-b", "overview-tx-b", "overview-key-b").status_code == 200

    with dashboard.transaction_event_store.Session() as session:
        session.add(dashboard.Discrepancy(
            id="overview-discrepancy-a",
            tenant_id="tenant-a",
            trans_id="overview-tx-a",
            anomaly_type="amount_mismatch",
            status="needs_review",
            severity="warning",
            details="Tenant A discrepancy",
            resolved=False,
        ))
        session.add(dashboard.Discrepancy(
            id="overview-discrepancy-b",
            tenant_id="tenant-b",
            trans_id="overview-tx-b",
            anomaly_type="amount_mismatch",
            status="needs_review",
            severity="critical",
            details="Tenant B discrepancy",
            resolved=False,
        ))
        session.commit()

    response = client.get("/api/v1/dashboard/overview")
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["tenant_id"] == "tenant-a"
    assert payload["data_source"] == "persisted_tenant_records"
    assert payload["transactions"]["total"] == 1
    assert payload["transactions"]["amount_by_currency"] == {"KES": "25.00"}
    assert payload["discrepancies"]["total"] == 1
    assert payload["discrepancies"]["open"] == 1
    assert payload["discrepancies"]["by_severity"] == {"warning": 1}


def test_dashboard_overview_validates_period_and_returns_period_sections(dashboard_api, monkeypatch):
    dashboard = dashboard_api
    client = dashboard.app.test_client()
    monkeypatch.setattr(
        dashboard,
        "runtime_config",
        replace(dashboard.runtime_config, tenant_id="tenant-period"),
    )

    assert _create(client, "tenant-period", "period-tx", "period-key").status_code == 200

    valid = client.get(
        "/api/v1/dashboard/overview",
        query_string={
            "from": "2026-09-01",
            "to": "2026-09-30",
            "timezone": "Africa/Nairobi",
            "interval": "day",
        },
    )
    assert valid.status_code == 200
    period_payload = valid.get_json()
    assert period_payload["period"]["timezone"] == "Africa/Nairobi"
    assert period_payload["period"]["interval"] == "day"
    assert "kpis" in period_payload
    assert "reconciliation" in period_payload
    assert "risk" in period_payload
    assert "mpesa" in period_payload
    assert "processing" in period_payload

    invalid_timezone = client.get(
        "/api/v1/dashboard/overview",
        query_string={"timezone": "Not/A-Timezone"},
    )
    assert invalid_timezone.status_code == 400
    assert invalid_timezone.get_json()["error"] == "invalid_timezone"

    invalid_range = client.get(
        "/api/v1/dashboard/overview",
        query_string={"from": "2026-10-02", "to": "2026-10-01"},
    )
    assert invalid_range.status_code == 400
    assert invalid_range.get_json()["error"] == "invalid_date_range"


def test_dashboard_unified_search_is_tenant_scoped(dashboard_api, monkeypatch):
    dashboard = dashboard_api
    client = dashboard.app.test_client()
    monkeypatch.setattr(
        dashboard,
        "runtime_config",
        replace(dashboard.runtime_config, tenant_id="tenant-search"),
    )

    assert _create(client, "tenant-search", "SEARCH-TENANT-A", "search-key-a").status_code == 200
    assert _create(client, "tenant-search-b", "SEARCH-TENANT-B", "search-key-b").status_code == 200

    tenant_a_search = client.get(
        "/api/v1/search",
        headers={"X-Tenant-ID": "tenant-search"},
        query_string={"q": "SEARCH-TENANT"},
    )
    assert tenant_a_search.status_code == 200
    tenant_a_results = tenant_a_search.get_json()["results"]
    assert any(item["type"] == "transaction" and item["title"] == "SEARCH-TENANT-A" for item in tenant_a_results)
    assert all(item["id"] != "SEARCH-TENANT-B" for item in tenant_a_results)

    cross_tenant_header = client.get(
        "/api/v1/search",
        headers={"X-Tenant-ID": "tenant-search-b"},
        query_string={"q": "SEARCH-TENANT"},
    )
    assert cross_tenant_header.status_code == 404


def test_organization_principal_only_sees_its_mpesa_account_transactions(dashboard_api, monkeypatch):
    from types import SimpleNamespace

    client = dashboard_api.app.test_client()
    assert _create(client, "tenant-org", "org-tx-a", "org-key-a").status_code == 200
    assert _create(client, "tenant-org", "other-tx-a", "other-key-a").status_code == 200

    with dashboard_api.transaction_event_store.Session() as session:
        rows = session.query(dashboard_api.Transaction).filter_by(tenant_id="tenant-org").all()
        for row in rows:
            row.provider_account_id = "600001" if row.trans_id == "org-tx-a" else "600002"
        from models import MpesaIntegration, Organization
        session.add(Organization(
            id="org-a",
            tenant_id="tenant-org",
            name="Org A",
            slug="org-a",
            owner_user_id="user-a",
        ))
        session.flush()
        session.add(MpesaIntegration(
            id="integration-a",
            tenant_id="tenant-org",
            organization_id="org-a",
            provider_id="provider-a",
            account_type="PAYBILL",
            environment="sandbox",
            shortcode="600001",
        ))
        session.commit()

    import transaction_routes
    monkeypatch.setattr(
        transaction_routes,
        "get_current_user",
        lambda: SimpleNamespace(
            tenant_id="tenant-org",
            organization_id="org-a",
            user_id="user-a",
        ),
    )
    response = client.get(
        "/api/v1/transactions/search",
        headers={"X-Tenant-ID": "tenant-org"},
    )
    assert response.status_code == 200
    items = response.get_json()["items"]
    assert [item["trans_id"] for item in items] == ["org-tx-a"]


def test_transaction_search_supports_server_side_lifecycle_filters(dashboard_api):
    client = dashboard_api.app.test_client()
    assert _create(client, "tenant-status", "status-tx-failed", "status-key-failed").status_code == 200
    assert _create(client, "tenant-status", "status-tx-received", "status-key-received").status_code == 200

    with dashboard_api.transaction_event_store.Session() as session:
        session.query(dashboard_api.Transaction).filter_by(
            tenant_id="tenant-status", trans_id="status-tx-failed"
        ).update({"status": "FAILED"})
        session.query(dashboard_api.Transaction).filter_by(
            tenant_id="tenant-status", trans_id="status-tx-received"
        ).update({"status": "RECEIVED"})
        session.commit()

    failed = client.get(
        "/api/v1/transactions/search?status=FAILED",
        headers={"X-Tenant-ID": "tenant-status"},
    )
    combined = client.get(
        "/api/v1/transactions/search?status=FAILED,RECEIVED",
        headers={"X-Tenant-ID": "tenant-status"},
    )
    assert failed.status_code == 200
    assert failed.json["total"] == 1
    assert failed.json["items"][0]["status"] == "FAILED"
    assert combined.status_code == 200
    assert combined.json["total"] == 2

def test_import_history_is_paginated_and_tenant_scoped(dashboard_api, monkeypatch):
    from types import SimpleNamespace

    dashboard = dashboard_api
    client = dashboard.app.test_client()
    monkeypatch.setattr(dashboard, "get_current_user", lambda: SimpleNamespace(tenant_id="tenant-import-a"))

    with dashboard.transaction_event_store.Session() as session:
        session.add_all([
            dashboard.ImportJob(
                id="import-job-a",
                tenant_id="tenant-import-a",
                source="mpesa",
                filename="tenant-a.csv",
                file_format="csv",
                object_key="tenant-import-a/import-job-a.csv",
                status="failed",
                records_received=4,
                records_valid=2,
                records_failed=2,
            ),
            dashboard.ImportJob(
                id="import-job-b",
                tenant_id="tenant-import-b",
                source="mpesa",
                filename="tenant-b.csv",
                file_format="csv",
                object_key="tenant-import-b/import-job-b.csv",
                status="completed",
                records_received=8,
                records_valid=8,
                records_failed=0,
            ),
        ])
        session.commit()

    response = client.get("/api/v1/imports?page=1&per_page=1")
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["total"] == 1
    assert payload["items"][0]["import_id"] == "import-job-a"
    assert payload["items"][0]["filename"] == "tenant-a.csv"

    failed = client.get("/api/v1/imports?status=failed")
    assert failed.status_code == 200
    assert failed.get_json()["total"] == 1


def test_expected_ledger_routes_preview_idempotency_and_tenant_scope(dashboard_api, monkeypatch, tmp_path):
    from types import SimpleNamespace

    from action_audit import ActionAuditEntry
    from batch_ingestion import ObjectStorage
    from expected_ledger import ExpectedLedgerImportService
    from models import ExpectedLedgerEntry

    dashboard = dashboard_api
    client = dashboard.app.test_client()
    principal = SimpleNamespace(tenant_id="tenant-upload", user_id="user-upload")
    monkeypatch.setattr(dashboard, "get_current_user", lambda: principal)
    dashboard.AuditBase.metadata.create_all(dashboard.primary_engine)
    monkeypatch.setattr(
        dashboard,
        "expected_ledger_import_service",
        ExpectedLedgerImportService(ObjectStorage(str(tmp_path / "objects"))),
    )
    csv_bytes = (
        b"expected_reference,amount,currency,payer_phone,expected_at\n"
        b"invoice-1,12.30,KES,0712345678,2026-03-01T12:00:00+03:00\n"
    )

    preview = client.post(
        "/api/v1/expected-ledger/preview",
        data={"file": (io.BytesIO(csv_bytes), "ledger.csv")},
        content_type="multipart/form-data",
    )
    assert preview.status_code == 200
    assert preview.json["records_accepted"] == 1

    headers = {"Idempotency-Key": "expected-ledger-request-1"}
    created = client.post(
        "/api/v1/expected-ledger/imports",
        data={"file": (io.BytesIO(csv_bytes), "ledger.csv")},
        headers=headers,
        content_type="multipart/form-data",
    )
    replay = client.post(
        "/api/v1/expected-ledger/imports",
        data={"file": (io.BytesIO(csv_bytes), "ledger.csv")},
        headers=headers,
        content_type="multipart/form-data",
    )
    conflict = client.post(
        "/api/v1/expected-ledger/imports",
        data={
            "file": (
                io.BytesIO(csv_bytes.replace(b"12.30", b"13.30")),
                "ledger.csv",
            )
        },
        headers=headers,
        content_type="multipart/form-data",
    )
    assert created.status_code == 202
    assert replay.status_code == 200
    assert replay.json["idempotent_replay"] is True
    assert replay.json["import_id"] == created.json["import_id"]
    assert conflict.status_code == 409
    assert conflict.json["error"] == "idempotency_conflict"

    listing = client.get("/api/v1/expected-ledger/imports")
    assert listing.status_code == 200
    assert listing.json["total"] == 1
    assert listing.json["items"][0]["import_id"] == created.json["import_id"]

    principal.tenant_id = "tenant-other"
    hidden = client.get(
        f"/api/v1/expected-ledger/imports/{created.json['import_id']}"
    )
    assert hidden.status_code == 404

    with dashboard.transaction_event_store.Session() as session:
        assert session.query(ExpectedLedgerEntry).count() == 0
        assert session.query(ActionAuditEntry).filter_by(
            tenant_id="tenant-upload",
            resource_type="expected_ledger_import",
        ).count() == 1


def test_reconciliation_results_collection_is_paginated_filtered_and_tenant_scoped(dashboard_api):
    from datetime import datetime

    from models import ReconciliationMatch

    session = dashboard_api.transaction_event_store.Session()
    try:
        session.add_all([
            ReconciliationMatch(
                id="match-a", tenant_id="tenant-a", transaction_id="txn-a",
                matched_record={"phone_number": "254700000000"}, matching_rules=["amount_exact"],
                match_score=0.98, match_timestamp=datetime.now(UTC),
                engine_version="test", status="MATCHED", processing_latency_ms=12.5,
            ),
            ReconciliationMatch(
                id="match-b", tenant_id="tenant-b", transaction_id="txn-b",
                matched_record=None, matching_rules=[], match_score=0.0,
                match_timestamp=datetime.now(UTC), engine_version="test",
                status="UNMATCHED", processing_latency_ms=15.0,
            ),
            ReconciliationMatch(
                id="match-c", tenant_id="tenant-a", transaction_id="txn-c",
                matched_record=None, matching_rules=["amount_tolerance"],
                match_score=0.75, match_timestamp=datetime.now(UTC),
                engine_version="test", status="PARTIAL",
                processing_latency_ms=18.0,
            ),
        ])
        session.commit()
    finally:
        session.close()

    client = dashboard_api.app.test_client()
    response = client.get("/api/v1/reconciliation/results?status=MATCHED&page=1&per_page=1", headers={"X-Tenant-ID": "tenant-a"})
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["total"] == 1
    assert payload["page"] == 1
    assert payload["per_page"] == 1
    assert payload["items"][0]["transaction_id"] == "txn-a"
    assert payload["items"][0]["status"] == "MATCHED"
    assert payload["items"][0]["has_matched_record"] is True
    assert "matched_record" not in payload["items"][0]

    hidden = client.get("/api/v1/reconciliation/results", headers={"X-Tenant-ID": "tenant-b"})
    assert hidden.status_code == 200
    assert hidden.get_json()["total"] == 1
    assert hidden.get_json()["items"][0]["transaction_id"] == "txn-b"

    candidates = client.get(
        "/api/v1/reconciliation/results?status=UNMATCHED,PARTIAL,MISMATCH",
        headers={"X-Tenant-ID": "tenant-a"},
    )
    assert candidates.status_code == 200
    assert candidates.get_json()["total"] == 1
    assert candidates.get_json()["items"][0]["transaction_id"] == "txn-c"

    invalid = client.get("/api/v1/reconciliation/results?status=SETTLED", headers={"X-Tenant-ID": "tenant-a"})
    assert invalid.status_code == 400
    assert invalid.get_json()["error"] == "invalid_status_filter"


def test_manual_matching_candidates_are_bounded_tenant_scoped_and_redacted(dashboard_api):
    from decimal import Decimal

    from models import ExpectedLedgerEntry, ImportJob

    client = dashboard_api.app.test_client()
    created = _create(client, "tenant-a", "manual-candidate-tx", "manual-candidate-key")
    assert created.status_code == 200
    with dashboard_api.transaction_event_store.Session() as session:
        transaction = session.query(dashboard_api.Transaction).filter_by(
            tenant_id="tenant-a",
            trans_id="manual-candidate-tx",
        ).one()
        transaction_id = transaction.id
        transaction_time = transaction.created_at
        session.add_all([
            ImportJob(
                id="ledger-import-a", tenant_id="tenant-a", source="expected_ledger",
                filename="ledger-a.csv", file_format="csv",
                object_key="tenant-a/ledger-a.csv", records_valid=1, status="completed",
            ),
            ImportJob(
                id="ledger-import-b", tenant_id="tenant-b", source="expected_ledger",
                filename="ledger-b.csv", file_format="csv",
                object_key="tenant-b/ledger-b.csv", records_valid=1, status="completed",
            ),
        ])
        session.flush()
        session.add_all([
            ExpectedLedgerEntry(
                id="ledger-entry-a", tenant_id="tenant-a", import_id="ledger-import-a",
                row_number=1, expected_reference="ledger-ref-a",
                expected_amount=Decimal("25.00"), currency="KES",
                payer_phone="254700000000", expected_at=transaction_time,
            ),
            ExpectedLedgerEntry(
                id="ledger-entry-b", tenant_id="tenant-b", import_id="ledger-import-b",
                row_number=1, expected_reference="ledger-ref-b",
                expected_amount=Decimal("25.00"), currency="KES",
                payer_phone="254711111111", expected_at=transaction_time,
            ),
        ])
        session.commit()

    response = client.get(
        f"/api/v1/manual-matching/candidates?transaction_id={transaction_id}",
        headers={"X-Tenant-ID": "tenant-a"},
    )
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["total"] == 1
    assert payload["items"][0]["id"] == "ledger-entry-a"
    assert payload["items"][0]["transaction_amount"] == "25.00"
    assert payload["items"][0]["expected_amount"] == "25.00"
    assert "payer_phone" not in payload["items"][0]

    hidden = client.get(
        f"/api/v1/manual-matching/candidates?transaction_id={transaction_id}",
        headers={"X-Tenant-ID": "tenant-b"},
    )
    invalid_window = client.get(
        f"/api/v1/manual-matching/candidates?transaction_id={transaction_id}&window_hours=169",
        headers={"X-Tenant-ID": "tenant-a"},
    )
    assert hidden.status_code == 404
    assert invalid_window.status_code == 400


def test_fraud_assessment_collection_is_tenant_scoped_and_filters_risk_level(dashboard_api):
    from datetime import datetime

    from models import FraudRiskAssessment

    session = dashboard_api.transaction_event_store.Session()
    try:
        session.add_all([
            FraudRiskAssessment(id="risk-a", tenant_id="tenant-a", transaction_id="txn-a", risk_score=0.91, risk_level="HIGH", action="review", reason_codes=["velocity"], model_version="test-v1", rules_triggered=["velocity"], features={}, created_at=datetime.now(UTC)),
            FraudRiskAssessment(id="risk-b", tenant_id="tenant-b", transaction_id="txn-b", risk_score=0.99, risk_level="CRITICAL", action="review", reason_codes=["velocity"], model_version="test-v1", rules_triggered=["velocity"], features={}, created_at=datetime.now(UTC)),
        ])
        session.commit()
    finally:
        session.close()

    client = dashboard_api.app.test_client()
    response = client.get("/api/v1/fraud/assessments?status=HIGH", headers={"X-Tenant-ID": "tenant-a"})
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["total"] == 1
    assert payload["items"][0]["transaction_id"] == "txn-a"
    assert payload["items"][0]["risk_level"] == "HIGH"

    hidden = client.get("/api/v1/fraud/assessments", headers={"X-Tenant-ID": "tenant-a"})
    assert hidden.status_code == 200
    assert all(item["transaction_id"] != "txn-b" for item in hidden.get_json()["items"])

    invalid = client.get("/api/v1/fraud/assessments?status=EXTREME", headers={"X-Tenant-ID": "tenant-a"})
    assert invalid.status_code == 400
    assert invalid.get_json()["error"] == "invalid_status_filter"


def test_import_route_accepts_a_streamed_upload_over_api_default_limit(dashboard_api, monkeypatch):
    from types import SimpleNamespace

    dashboard = dashboard_api
    captured = {}

    def submit(_session, *, tenant_id, source, filename, content):
        captured.update(
            tenant_id=tenant_id,
            source=source,
            filename=filename,
            content=content.read(),
        )
        return SimpleNamespace(
            id="import-streamed",
            tenant_id=tenant_id,
            source=source,
            filename=filename,
            status="queued",
            records_received=0,
            records_valid=0,
            records_failed=0,
        )

    monkeypatch.setattr(dashboard, "get_current_user", lambda: SimpleNamespace(tenant_id="tenant-upload"))
    monkeypatch.setattr("auth_rbac.get_current_user", lambda: SimpleNamespace(tenant_id="tenant-upload"))
    monkeypatch.setattr(dashboard.batch_import_service, "submit", submit)
    upload = b"x" * (1024 * 1024 + 1)

    response = dashboard.app.test_client().post(
        "/api/v1/imports",
        data={"file": (io.BytesIO(upload), "statement.csv")},
        content_type="multipart/form-data",
    )

    assert response.status_code == 202
    assert captured["tenant_id"] == "tenant-upload"
    assert captured["content"] == upload
