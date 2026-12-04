from __future__ import annotations

import csv
import importlib
import io
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal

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


def test_transaction_search_and_detail_return_safe_c2b_projection(dashboard_api):
    client = dashboard_api.app.test_client()
    transaction_id = "daraja-detail-001"
    callback_payload = {
        "TransID": transaction_id,
        "TransTime": "20260913120000",
        "TransAmount": "25.00",
        "TransactionType": "Pay Bill",
        "BusinessShortCode": "600000",
        "BillRefNumber": "ACCOUNT-42",
        "InvoiceNumber": "INV-42",
        "ThirdPartyTransID": "EXT-42",
        "MSISDN": "254712345678",
        "FirstName": "Ada",
        "MiddleName": "M.",
        "LastName": "Lovelace",
        "OrgAccountBalance": "500.25",
    }
    response = client.post(
        "/api/v1/transactions",
        headers={"Idempotency-Key": "c2b-detail-001", "X-Tenant-ID": "tenant-c2b"},
        json={
            **_transaction_payload(transaction_id),
            **callback_payload,
        },
    )
    assert response.status_code == 200

    from data_protection import encrypt_value
    from pesaguard_backend_pipeline.models import MpesaCallbackInboxEvent

    with dashboard_api.transaction_event_store.Session() as session:
        transaction = session.query(dashboard_api.Transaction).filter_by(
            tenant_id="tenant-c2b",
            trans_id=transaction_id,
        ).one()
        transaction_row_id = transaction.id
        session.add(MpesaCallbackInboxEvent(
            id="callback-detail-001",
            tenant_id="tenant-c2b",
            organization_id=None,
            integration_id=None,
            environment="legacy",
            provider_account_scope="legacy:600000",
            provider_transaction_id=transaction_id,
            payload_hash="a" * 64,
            payload_ciphertext=encrypt_value(callback_payload),
            status="processed",
            attempt_count=1,
            max_attempts=5,
            received_at=datetime(2026, 9, 13, 9, 1, tzinfo=UTC),
            processed_at=datetime(2026, 9, 13, 9, 2, tzinfo=UTC),
        ))
        session.commit()

    detail = client.get(
        f"/api/v1/transactions/{transaction_row_id}",
        headers={"X-Tenant-ID": "tenant-c2b"},
    )
    search = client.get(
        "/api/v1/transactions/search",
        headers={"X-Tenant-ID": "tenant-c2b"},
    )

    assert detail.status_code == search.status_code == 200
    c2b = detail.json["c2b_details"]
    assert c2b["transaction_type"] == "Pay Bill"
    assert c2b["transaction_time"] == "20260913120000"
    assert c2b["transaction_time_iso"] == "2026-09-13T09:00:00+00:00"
    assert c2b["account_reference"] == "ACCOUNT-42"
    assert c2b["invoice_number"] == "INV-42"
    assert c2b["third_party_reference"] == "EXT-42"
    assert c2b["amount_as_received"] == "25.00"
    assert c2b["reported_org_account_balance"] == "500.25"
    assert c2b["customer_name"] == "Ada M. Lovelace"
    assert c2b["customer_phone_masked"] == "2547****5678"
    assert c2b["daraja"]["callback_received_at"] == "2026-09-13T09:01:00+00:00"
    assert c2b["daraja"]["callback_processed_at"] == "2026-09-13T09:02:00+00:00"
    assert c2b["daraja"]["payload_hash"] == "a" * 64
    assert c2b["daraja"]["raw_payload_reference"] == "callback-detail-001"
    assert "254712345678" not in detail.get_data(as_text=True)
    assert "raw_payload" not in detail.json
    assert search.json["synced_at"].endswith("+00:00")
    assert search.json["items"][0]["c2b_details"]["customer_phone_masked"] == "2547****5678"


def test_transaction_export_returns_filtered_tenant_scoped_safe_csv(dashboard_api):
    client = dashboard_api.app.test_client()
    payload = {
        **_transaction_payload("csv-receipt-a"),
        "TransactionType": "PayBill",
        "BillRefNumber": "=SUM(1,1)",
        "FirstName": "Ada",
        "MSISDN": "254712345678",
    }
    created = client.post(
        "/api/v1/transactions",
        headers={
            "Idempotency-Key": "csv-export-a",
            "X-Tenant-ID": "tenant-export",
        },
        json=payload,
    )
    assert created.status_code == 200
    assert _create(
        client,
        "tenant-export",
        "csv-receipt-a2",
        "csv-export-a2",
    ).status_code == 200
    assert _create(client, "tenant-other", "csv-receipt-b", "csv-export-b").status_code == 200

    response = client.get(
        "/api/v1/transactions/export?filter=csv-receipt-a&per_page=1&sort=created_at:desc",
        headers={"X-Tenant-ID": "tenant-export"},
    )

    assert response.status_code == 200
    assert response.mimetype == "text/csv"
    assert "attachment; filename=pesaguard-transactions-" in response.headers["Content-Disposition"]
    assert "no-store" in response.headers["Cache-Control"]
    csv_rows = list(csv.reader(io.StringIO(response.get_data(as_text=True))))
    assert len(csv_rows) == 3
    headers = csv_rows[0]
    exported_rows = [dict(zip(headers, values, strict=True)) for values in csv_rows[1:]]
    assert {row["Transaction ID"] for row in exported_rows} == {
        "csv-receipt-a",
        "csv-receipt-a2",
    }
    exported = next(row for row in exported_rows if row["Transaction ID"] == "csv-receipt-a")
    assert exported["Transaction ID"] == "csv-receipt-a"
    assert exported["Transaction Type"] == "PayBill"
    assert exported["Account Reference"] == "'=SUM(1,1)"
    assert exported["Customer Phone (masked)"] == "2547****5678"
    assert "254712345678" not in response.get_data(as_text=True)
    assert "csv-receipt-b" not in response.get_data(as_text=True)


def test_transaction_export_uses_keyset_batches_beyond_the_table_page_size(dashboard_api):
    with dashboard_api.transaction_event_store.Session() as session:
        session.add_all([
            dashboard_api.Transaction(
                id=f"boundary-tx-{index:03d}",
                trans_id=f"boundary-receipt-{index:03d}",
                tenant_id="tenant-export-boundary",
                provider_account_id="600000",
                provider="mpesa",
                idempotency_key=f"boundary-key-{index:03d}",
                provider_transaction_id=f"boundary-receipt-{index:03d}",
                trans_amount=Decimal("1.00"),
                currency="KES",
                msisdn="254700000000",
                business_short_code="600000",
                trans_time="20261201000000",
                raw_payload={},
                created_at=datetime(2026, 12, 1, tzinfo=UTC),
            )
            for index in range(251)
        ])
        session.commit()

    response = dashboard_api.app.test_client().get(
        "/api/v1/transactions/export?filter=boundary-receipt-&per_page=1&sort=created_at:desc",
        headers={"X-Tenant-ID": "tenant-export-boundary"},
    )

    assert response.status_code == 200
    rows = list(csv.DictReader(io.StringIO(response.get_data(as_text=True))))
    assert len(rows) == 251
    assert [row["Internal PesaGuard Transaction ID"] for row in rows] == [
        f"boundary-tx-{index:03d}" for index in range(251)
    ]


@pytest.mark.parametrize(
    ("query", "error"),
    [
        ("?page=0", "invalid_pagination"),
        ("?per_page=101", "invalid_pagination"),
        ("?sort=tenant_id:asc", "invalid_sort"),
        ("?status=SETTLED", "invalid_status_filter"),
        ("?reconciliation_status=settled", "invalid_reconciliation_status_filter"),
    ],
)
def test_transaction_search_rejects_invalid_query_parameters(dashboard_api, query, error):
    response = dashboard_api.app.test_client().get(
        f"/api/v1/transactions/search{query}",
        headers={"X-Tenant-ID": "tenant-a"},
    )

    assert response.status_code == 400
    assert response.json["error"] == error


def test_transaction_search_filters_and_sorts_persisted_records_within_tenant(dashboard_api):
    client = dashboard_api.app.test_client()
    assert _create(client, "tenant-filter", "filter-tx-15", "filter-key-15").status_code == 200
    assert _create(client, "tenant-filter", "filter-tx-20", "filter-key-20").status_code == 200
    assert _create(client, "tenant-filter", "filter-tx-30", "filter-key-30").status_code == 200
    assert _create(client, "tenant-other", "filter-tx-other", "filter-key-other").status_code == 200

    with dashboard_api.transaction_event_store.Session() as session:
        session.query(dashboard_api.Transaction).filter_by(
            tenant_id="tenant-filter", trans_id="filter-tx-15"
        ).update({
            "trans_amount": "15.00",
            "created_at": datetime(2026, 10, 18, 10, tzinfo=UTC),
        })
        session.query(dashboard_api.Transaction).filter_by(
            tenant_id="tenant-filter", trans_id="filter-tx-20"
        ).update({
            "trans_amount": "20.00",
            "created_at": datetime(2026, 10, 18, 11, tzinfo=UTC),
            "provider": "safaricom",
        })
        session.query(dashboard_api.Transaction).filter_by(
            tenant_id="tenant-filter", trans_id="filter-tx-30"
        ).update({
            "trans_amount": "30.00",
            "created_at": datetime(2026, 10, 19, 0, tzinfo=UTC),
        })
        session.commit()

    response = client.get(
        "/api/v1/transactions/search",
        query_string={
            "start_at": "2026-10-18T00:00:00Z",
            "end_at": "2026-10-19T00:00:00Z",
            "min_amount": "10.00",
            "max_amount": "20.00",
            "sort": "trans_amount:desc",
        },
        headers={"X-Tenant-ID": "tenant-filter"},
    )

    assert response.status_code == 200
    payload = response.get_json()
    assert payload["total"] == 2
    assert [item["trans_id"] for item in payload["items"]] == [
        "filter-tx-20",
        "filter-tx-15",
    ]
    assert payload["items"][0]["provider"] == "safaricom"
    assert payload["items"][0]["trans_amount"] == "20.00"
    assert all("msisdn" not in item and "raw_payload" not in item for item in payload["items"])

    provider_response = client.get(
        "/api/v1/transactions/search",
        query_string={"provider": "safaricom"},
        headers={"X-Tenant-ID": "tenant-filter"},
    )
    assert provider_response.status_code == 200
    assert provider_response.get_json()["total"] == 1
    assert provider_response.get_json()["items"][0]["trans_id"] == "filter-tx-20"


def test_transaction_search_filters_by_daraja_type_and_reconciliation_status(dashboard_api):
    client = dashboard_api.app.test_client()
    transaction_id = "type-filter-match"
    payload = {
        **_transaction_payload(transaction_id),
        "TransID": transaction_id,
        "TransactionType": "Buy Goods",
    }
    created = client.post(
        "/api/v1/transactions",
        headers={"Idempotency-Key": "type-filter-key", "X-Tenant-ID": "tenant-type-filter"},
        json=payload,
    )
    assert created.status_code == 200

    from pesaguard_backend_pipeline.models import ReconciliationMatch

    with dashboard_api.transaction_event_store.Session() as session:
        transaction = session.query(dashboard_api.Transaction).filter_by(
            tenant_id="tenant-type-filter",
            trans_id=transaction_id,
        ).one()
        session.add(ReconciliationMatch(
            id="type-filter-match-result",
            tenant_id="tenant-type-filter",
            transaction_id=transaction.trans_id,
            matched_record={"id": "ledger-entry-42"},
            matching_rules=["receipt_number"],
            match_score=1,
            match_timestamp=datetime(2026, 9, 13, 9, tzinfo=UTC),
            engine_version="test",
            status="MATCHED",
            processing_latency_ms=1,
        ))
        session.commit()

    type_results = client.get(
        "/api/v1/transactions/search?transaction_type=Buy%20Goods",
        headers={"X-Tenant-ID": "tenant-type-filter"},
    )
    reconciliation_results = client.get(
        "/api/v1/transactions/search?reconciliation_status=matched",
        headers={"X-Tenant-ID": "tenant-type-filter"},
    )

    assert type_results.status_code == reconciliation_results.status_code == 200
    assert type_results.json["total"] == 1
    assert type_results.json["items"][0]["c2b_details"]["transaction_type"] == "Buy Goods"
    assert reconciliation_results.json["total"] == 1
    assert reconciliation_results.json["items"][0]["c2b_details"]["processing"]["reconciliation_status"] == "matched"


def test_transaction_review_actions_are_idempotent_audited_and_separate_from_lifecycle(
    dashboard_api,
    monkeypatch,
):
    client = dashboard_api.app.test_client()
    assert _create(client, "tenant-review", "review-tx-1", "review-create-key").status_code == 200
    with dashboard_api.transaction_event_store.Session() as session:
        transaction = session.query(dashboard_api.Transaction).filter_by(
            tenant_id="tenant-review",
            trans_id="review-tx-1",
        ).one()
        transaction_id = transaction.id
        original_status = transaction.status

    from auth_rbac import AuthRBAC
    from auth_seed import seed_account
    from models import TransactionEvent, TransactionReviewState

    review_roles = ["admin", "analyst"]
    seed_account(dashboard_api.SessionLocal, user_id="review-admin", tenant_id="tenant-review", roles=review_roles)
    session = dashboard_api.SessionLocal()
    try:
        organization = session.query(dashboard_api.Organization).filter_by(tenant_id="tenant-review").one()
        organization.settings = {"activation": {"status": "ACTIVE"}}
        session.add(dashboard_api.MpesaIntegration(
            id="review-integration",
            tenant_id="tenant-review",
            organization_id=organization.id,
            provider_id="review-provider",
            account_type="PAYBILL",
            environment="sandbox",
            shortcode="600000",
        ))
        session.commit()
    finally:
        session.close()
    token = AuthRBAC.generate_token(
        user_id="review-admin",
        username="review-admin",
        tenant_id="tenant-review",
        roles=review_roles,
    )
    monkeypatch.setenv("PESAGUARD_API_AUTH_REQUIRED", "1")
    headers = {
        "Authorization": f"Bearer {token}",
        "X-Tenant-ID": "tenant-review",
        "Idempotency-Key": "review-action-1",
    }

    first = client.post(
        f"/api/v1/transactions/{transaction_id}/review",
        headers=headers,
        json={"action": "mark_reviewed"},
    )
    replay = client.post(
        f"/api/v1/transactions/{transaction_id}/review",
        headers=headers,
        json={"action": "mark_reviewed"},
    )
    changed = client.post(
        f"/api/v1/transactions/{transaction_id}/review",
        headers={**headers, "Idempotency-Key": "review-action-2"},
        json={"action": "flag_disputed"},
    )
    conflict = client.post(
        f"/api/v1/transactions/{transaction_id}/review",
        headers={**headers, "Idempotency-Key": "review-action-2"},
        json={"action": "mark_matched"},
    )

    assert first.status_code == replay.status_code == changed.status_code == 200, (
        first.get_json(),
        replay.get_json(),
        changed.get_json(),
    )
    assert conflict.status_code == 409
    assert conflict.json["error"] == "idempotency_conflict"
    assert first.json["review_state"] == "reviewed"
    assert first.json["duplicate"] is False
    assert first.json["reviewed_at"].endswith("+00:00")
    assert replay.json["duplicate"] is True
    assert changed.json["review_state"] == "disputed"
    assert changed.json["duplicate"] is False

    with dashboard_api.transaction_event_store.Session() as session:
        transaction = session.query(dashboard_api.Transaction).filter_by(id=transaction_id).one()
        review = session.query(TransactionReviewState).filter_by(
            tenant_id="tenant-review",
            transaction_id=transaction_id,
        ).one()
        events = session.query(TransactionEvent).filter_by(
            tenant_id="tenant-review",
            transaction_id=transaction_id,
            event_type="TRANSACTION_REVIEW_UPDATED",
        ).all()
    assert transaction.status == original_status
    assert review.review_state == "disputed"
    assert review.reviewed_by_user_id == "review-admin"
    assert len(events) == 2

    listing = client.get(
        "/api/v1/transactions/search",
        headers={"Authorization": f"Bearer {token}", "X-Tenant-ID": "tenant-review"},
    )
    assert listing.status_code == 200
    assert listing.json["items"][0]["review_state"] == "disputed"
    assert listing.json["items"][0]["reviewed"] is True
    assert listing.json["items"][0]["reviewed_at"].endswith("+00:00")

    detail = client.get(
        f"/api/v1/transactions/{transaction_id}",
        headers={"Authorization": f"Bearer {token}", "X-Tenant-ID": "tenant-review"},
    )
    assert detail.status_code == 200
    assert detail.json["review_state"] == "disputed"
    assert detail.json["review_updated_at"].endswith("+00:00")


def test_transaction_review_requires_permission_and_hides_other_tenants(
    dashboard_api,
    monkeypatch,
):
    client = dashboard_api.app.test_client()
    assert _create(client, "tenant-review-a", "review-scope-a", "review-scope-key-a").status_code == 200
    assert _create(client, "tenant-review-b", "review-scope-b", "review-scope-key-b").status_code == 200
    with dashboard_api.transaction_event_store.Session() as session:
        transaction = session.query(dashboard_api.Transaction).filter_by(
            tenant_id="tenant-review-a",
            trans_id="review-scope-a",
        ).one()
        transaction_id = transaction.id

    from auth_rbac import AuthRBAC
    from auth_seed import seed_account

    seed_account(dashboard_api.SessionLocal, user_id="review-reader", tenant_id="tenant-review-a", roles=["finance"])
    seed_account(dashboard_api.SessionLocal, user_id="review-other-tenant", tenant_id="tenant-review-b", roles=["admin"])
    session = dashboard_api.SessionLocal()
    try:
        for tenant_id in ("tenant-review-a", "tenant-review-b"):
            organization = session.query(dashboard_api.Organization).filter_by(tenant_id=tenant_id).one()
            organization.settings = {"activation": {"status": "ACTIVE"}}
            session.add(dashboard_api.MpesaIntegration(
                id=f"review-integration-{tenant_id}",
                tenant_id=tenant_id,
                organization_id=organization.id,
                provider_id=f"review-provider-{tenant_id}",
                account_type="PAYBILL",
                environment="sandbox",
                shortcode="600000",
            ))
        session.commit()
    finally:
        session.close()
    reader_token = AuthRBAC.generate_token(
        user_id="review-reader",
        username="review-reader",
        tenant_id="tenant-review-a",
        roles=["finance"],
    )
    other_token = AuthRBAC.generate_token(
        user_id="review-other-tenant",
        username="review-other-tenant",
        tenant_id="tenant-review-b",
        roles=["admin"],
    )
    monkeypatch.setenv("PESAGUARD_API_AUTH_REQUIRED", "1")

    denied = client.post(
        f"/api/v1/transactions/{transaction_id}/review",
        headers={
            "Authorization": f"Bearer {reader_token}",
            "X-Tenant-ID": "tenant-review-a",
            "Idempotency-Key": "review-denied",
        },
        json={"action": "mark_reviewed"},
    )
    hidden = client.post(
        f"/api/v1/transactions/{transaction_id}/review",
        headers={
            "Authorization": f"Bearer {other_token}",
            "X-Tenant-ID": "tenant-review-b",
            "Idempotency-Key": "review-cross-tenant",
        },
        json={"action": "mark_reviewed"},
    )

    assert denied.status_code == 403
    assert hidden.status_code == 404


@pytest.mark.parametrize(
    ("body", "headers", "error"),
    [
        ({"action": "settle"}, {"Idempotency-Key": "review-invalid-action"}, "invalid_review_action"),
        ({"action": "mark_reviewed", "reason": "extra"}, {"Idempotency-Key": "review-extra-field"}, "invalid_request"),
        ({"action": "mark_reviewed"}, {}, "invalid_idempotency_key"),
    ],
)
def test_transaction_review_rejects_invalid_actions_and_missing_idempotency(
    dashboard_api,
    body,
    headers,
    error,
):
    client = dashboard_api.app.test_client()
    assert _create(client, "tenant-review-invalid", "review-invalid-tx", "review-invalid-create").status_code == 200
    with dashboard_api.transaction_event_store.Session() as session:
        transaction = session.query(dashboard_api.Transaction).filter_by(
            tenant_id="tenant-review-invalid",
            trans_id="review-invalid-tx",
        ).one()
        transaction_id = transaction.id
    response = client.post(
        f"/api/v1/transactions/{transaction_id}/review",
        headers={"X-Tenant-ID": "tenant-review-invalid", **headers},
        json=body,
    )
    assert response.status_code == 400
    assert response.json["error"] == error


@pytest.mark.parametrize(
    ("query", "error"),
    [
        ("?start_at=2026-10-18T00:00:00", "invalid_date_filter"),
        ("?start_at=2026-10-19T00:00:00Z&end_at=2026-10-18T00:00:00Z", "invalid_date_filter"),
        ("?min_amount=-1", "invalid_amount_filter"),
        ("?max_amount=1.001", "invalid_amount_filter"),
        ("?min_amount=20&max_amount=10", "invalid_amount_filter"),
    ],
)
def test_transaction_search_rejects_invalid_date_and_amount_filters(dashboard_api, query, error):
    response = dashboard_api.app.test_client().get(
        f"/api/v1/transactions/search{query}",
        headers={"X-Tenant-ID": "tenant-a"},
    )

    assert response.status_code == 400
    assert response.json["error"] == error


def test_transaction_lineage_response_is_tenant_scoped(dashboard_api, monkeypatch):
    client = dashboard_api.app.test_client()
    session = dashboard_api._open_session()
    try:
        session.add_all([
            dashboard_api.LineageRecord(
                tenant_id="tenant-a",
                transaction_id="shared-lineage-transaction",
                event_id="tenant-a-event",
                stage="normalized",
                source="mpesa",
                source_event_id="provider-event-a",
                upstream_event_id=None,
                ingestion_time=datetime.now(UTC),
                pipeline_version="pipeline-v1",
                transformation_version="normalize-v1",
            ),
            dashboard_api.LineageRecord(
                tenant_id="tenant-b",
                transaction_id="shared-lineage-transaction",
                event_id="tenant-b-event",
                stage="normalized",
                source="bank",
                source_event_id="provider-event-b",
                upstream_event_id=None,
                ingestion_time=datetime.now(UTC),
                pipeline_version="pipeline-v1",
                transformation_version="normalize-v1",
            ),
        ])
        session.commit()
    finally:
        session.close()

    from auth_rbac import AuthRBAC
    from auth_seed import seed_account

    seed_account(dashboard_api.SessionLocal, user_id="lineage-reader-a", tenant_id="tenant-a", roles=["analyst"])
    seed_account(dashboard_api.SessionLocal, user_id="lineage-reader-b", tenant_id="tenant-b", roles=["analyst"])
    token_a = AuthRBAC.generate_token(
        user_id="lineage-reader-a",
        username="lineage-reader-a",
        tenant_id="tenant-a",
        roles=["analyst"],
    )
    token_b = AuthRBAC.generate_token(
        user_id="lineage-reader-b",
        username="lineage-reader-b",
        tenant_id="tenant-b",
        roles=["analyst"],
    )
    monkeypatch.setenv("PESAGUARD_API_AUTH_REQUIRED", "1")

    tenant_a = client.get(
        "/api/v1/lineage/transactions/shared-lineage-transaction",
        headers={"Authorization": f"Bearer {token_a}", "X-Tenant-ID": "tenant-a"},
    )
    tenant_b = client.get(
        "/api/v1/lineage/transactions/shared-lineage-transaction",
        headers={"Authorization": f"Bearer {token_b}", "X-Tenant-ID": "tenant-b"},
    )

    assert tenant_a.status_code == tenant_b.status_code == 200
    assert tenant_a.json["tenant_id"] == "tenant-a"
    assert [item["source_event_id"] for item in tenant_a.json["items"]] == ["provider-event-a"]
    assert tenant_b.json["tenant_id"] == "tenant-b"
    assert [item["source_event_id"] for item in tenant_b.json["items"]] == ["provider-event-b"]


def test_operations_outbox_metrics_are_tenant_scoped_and_handle_naive_db_timestamps(
    dashboard_api,
    monkeypatch,
):
    from action_audit import ActionAuditEntry, ActionAuditRecord, persist_audit_event
    from auth_rbac import AuthRBAC
    from auth_seed import seed_account

    ActionAuditEntry.metadata.create_all(dashboard_api.primary_engine, checkfirst=True)
    session = dashboard_api._open_session()
    now = datetime.now(UTC)
    try:
        _, tenant_a_outbox, _ = persist_audit_event(
            session,
            ActionAuditRecord(
                "tenant-a",
                "worker",
                "configuration.updated",
                request_id="outbox-tenant-a",
            ),
        )
        tenant_a_outbox.status = "failed"
        tenant_a_outbox.created_at = now - timedelta(minutes=2)
        persist_audit_event(
            session,
            ActionAuditRecord(
                "tenant-b",
                "worker",
                "configuration.updated",
                request_id="outbox-tenant-b",
            ),
        )
        session.commit()
    finally:
        session.close()

    seed_account(dashboard_api.SessionLocal, user_id="outbox-reader-a", tenant_id="tenant-a", roles=["analyst"])
    seed_account(dashboard_api.SessionLocal, user_id="outbox-reader-b", tenant_id="tenant-b", roles=["analyst"])
    token_a = AuthRBAC.generate_token(
        user_id="outbox-reader-a",
        username="outbox-reader-a",
        tenant_id="tenant-a",
        roles=["analyst"],
    )
    token_b = AuthRBAC.generate_token(
        user_id="outbox-reader-b",
        username="outbox-reader-b",
        tenant_id="tenant-b",
        roles=["analyst"],
    )
    monkeypatch.setenv("PESAGUARD_API_AUTH_REQUIRED", "1")

    tenant_a = dashboard_api.app.test_client().get(
        "/api/v1/operations/outbox",
        headers={"Authorization": f"Bearer {token_a}", "X-Tenant-ID": "tenant-a"},
    )
    tenant_b = dashboard_api.app.test_client().get(
        "/api/v1/operations/outbox",
        headers={"Authorization": f"Bearer {token_b}", "X-Tenant-ID": "tenant-b"},
    )

    assert tenant_a.status_code == tenant_b.status_code == 200
    assert tenant_a.json["tenant_id"] == "tenant-a"
    assert tenant_a.json["failed"] == 1
    assert tenant_a.json["pending"] == 0
    assert tenant_a.json["oldest_pending_lag_seconds"] >= 120
    assert tenant_b.json["tenant_id"] == "tenant-b"
    assert tenant_b.json["pending"] == 1
    assert tenant_b.json["failed"] == 0


def test_reconciliation_request_is_idempotent_and_tenant_scoped(dashboard_api, monkeypatch):
    import background_tasks

    enqueued = []

    def enqueue(tenant_id, transaction_id, idempotency_key):
        enqueued.append((tenant_id, transaction_id, idempotency_key))
        return {"status": "queued", "job_id": "reconciliation-test-job", "queue": "test"}

    reconciliation_queue = importlib.import_module(
        "pesaguard.workers.reconciliation.queue"
    )
    monkeypatch.setattr(
        reconciliation_queue,
        "enqueue_reconciliation_request",
        enqueue,
    )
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
        transaction_a = session.query(dashboard.Transaction).filter_by(
            tenant_id="tenant-a",
            trans_id="overview-tx-a",
        ).one()
        transaction_a.raw_payload = {**transaction_a.raw_payload, "TransactionType": "STK_PUSH"}
        transaction_b = session.query(dashboard.Transaction).filter_by(
            tenant_id="tenant-b",
            trans_id="overview-tx-b",
        ).one()
        transaction_b.raw_payload = {**transaction_b.raw_payload, "TransactionType": "Pay Bill"}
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
    assert payload["transactions"]["payment_methods"] == {"STK Push": 1}
    assert payload["transactions"]["recent"][0]["method"] == "STK Push"
    assert payload["discrepancies"]["total"] == 1
    assert payload["discrepancies"]["open"] == 1
    assert payload["discrepancies"]["by_severity"] == {"warning": 1}
    assert "raw_payload" not in repr(payload)
    assert "254700000000" not in repr(payload)


def test_dashboard_payment_method_categories_use_known_provider_types(dashboard_api):
    dashboard = dashboard_api

    assert dashboard._dashboard_payment_method("CustomerPayBillOnline") == "STK Push"
    assert dashboard._dashboard_payment_method("STK_PUSH") == "STK Push"
    assert dashboard._dashboard_payment_method("Pay Bill") == "C2B Paybill"
    assert dashboard._dashboard_payment_method("CustomerBuyGoodsOnline") == "C2B Buy Goods"
    assert dashboard._dashboard_payment_method("B2B") == "B2B Transfer"
    assert dashboard._dashboard_payment_method("unrecognized-provider-value") is None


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
    from datetime import datetime
    from types import SimpleNamespace

    client = dashboard_api.app.test_client()
    assert _create(client, "tenant-org", "org-tx-a", "org-key-a").status_code == 200
    assert _create(client, "tenant-org", "other-tx-a", "other-key-a").status_code == 200

    with dashboard_api.transaction_event_store.Session() as session:
        rows = session.query(dashboard_api.Transaction).filter_by(tenant_id="tenant-org").all()
        for row in rows:
            row.provider_account_id = "600001" if row.trans_id == "org-tx-a" else "600002"
        from models import MpesaIntegration, Organization, ReconciliationMatch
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
        session.add_all([
            ReconciliationMatch(
                id="org-match-a",
                tenant_id="tenant-org",
                transaction_id="org-tx-a",
                matched_record=None,
                matching_rules=[],
                match_score=0,
                match_timestamp=datetime.now(UTC),
                engine_version="test",
                status="UNMATCHED",
                processing_latency_ms=1,
            ),
            ReconciliationMatch(
                id="org-match-b",
                tenant_id="tenant-org",
                transaction_id="other-tx-a",
                matched_record=None,
                matching_rules=[],
                match_score=0,
                match_timestamp=datetime.now(UTC),
                engine_version="test",
                status="UNMATCHED",
                processing_latency_ms=1,
            ),
        ])
        session.commit()
        org_transaction_record_id = session.query(dashboard_api.Transaction.id).filter_by(
            tenant_id="tenant-org",
            trans_id="org-tx-a",
        ).scalar()

    transaction_routes = importlib.import_module(
        "pesaguard.modules.transactions.presentation.routes"
    )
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
    outcomes = client.get(
        "/api/v1/reconciliation/results",
        headers={"X-Tenant-ID": "tenant-org"},
    )
    assert outcomes.status_code == 200
    outcome_items = outcomes.get_json()["items"]
    assert [item["transaction_id"] for item in outcome_items] == ["org-tx-a"]
    assert outcome_items[0]["transaction_record_id"] == org_transaction_record_id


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
                submission_correlation_id="import-request-correlation",
                validation_rule_snapshots=[{
                    "id": "rule-amount",
                    "version": 2,
                    "payload": {
                        "source": "mpesa",
                        "field": "amount",
                        "condition": "positive_decimal",
                        "severity": "blocking",
                    },
                }],
                current_stage="failed",
                pipeline_stage_history=[
                    {
                        "stage": "opening_file",
                        "started_at": "2026-12-01T10:00:00+00:00",
                        "completed_at": "2026-12-01T10:00:01+00:00",
                    },
                    {
                        "stage": "failed",
                        "started_at": "2026-12-01T10:00:01+00:00",
                        "completed_at": "2026-12-01T10:00:02+00:00",
                    },
                ],
                error_summary=[
                    {"record": 2, "error": "Sensitive row value must not be exposed."},
                    {"row": 0, "code": "invalid_amount"},
                    *[
                        {"record": record, "error": "Sensitive row value must not be exposed."}
                        for record in range(3, 22)
                    ],
                ],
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
    assert payload["items"][0]["validation_rules"] == [{"id": "rule-amount", "version": 2}]

    failed = client.get("/api/v1/imports?status=failed")
    assert failed.status_code == 200
    assert failed.get_json()["total"] == 1

    details = client.get("/api/v1/imports/import-job-a")
    assert details.status_code == 200
    details_payload = details.get_json()
    assert details_payload["error_summary_count"] == 21
    assert details_payload["submission_correlation_id"] == "import-request-correlation"
    assert details_payload["validation_rules"] == [{"id": "rule-amount", "version": 2}]
    assert len(details_payload["errors"]) == 20
    assert details_payload["current_stage"] == "failed"
    assert [stage["stage"] for stage in details_payload["pipeline_stages"]] == ["opening_file", "failed"]
    assert details_payload["errors"] == [
        {"record": 2, "code": "IMPORT_RECORD_REJECTED"},
        {"record": 0, "code": "INVALID_AMOUNT"},
        *[
            {"record": record, "code": "IMPORT_RECORD_REJECTED"}
            for record in range(3, 21)
        ],
    ]
    assert "Sensitive row value" not in details.get_data(as_text=True)
    assert "positive_decimal" not in details.get_data(as_text=True)
    assert client.get("/api/v1/imports/import-job-b").status_code == 404


def test_import_source_activity_is_tenant_scoped_bounded_and_does_not_infer_freshness(dashboard_api, monkeypatch):
    from datetime import UTC, datetime, timedelta
    from types import SimpleNamespace

    dashboard = dashboard_api
    monkeypatch.setattr(dashboard, "get_current_user", lambda: SimpleNamespace(tenant_id="tenant-source-a"))
    now = datetime.now(UTC)

    with dashboard.transaction_event_store.Session() as session:
        session.add_all([
            dashboard.ImportJob(
                id="source-import-completed",
                tenant_id="tenant-source-a",
                source="mpesa",
                filename="source-a.csv",
                file_format="csv",
                object_key="tenant-source-a/source-import-completed.csv",
                status="completed",
                records_received=3,
                records_valid=3,
                records_failed=0,
                created_at=now - timedelta(days=1),
                completed_at=now - timedelta(hours=12),
            ),
            dashboard.ImportJob(
                id="source-import-failed",
                tenant_id="tenant-source-a",
                source="mpesa",
                filename="source-b.csv",
                file_format="csv",
                object_key="tenant-source-a/source-import-failed.csv",
                status="failed",
                records_received=2,
                records_valid=1,
                records_failed=1,
                created_at=now - timedelta(hours=2),
            ),
            dashboard.ImportJob(
                id="source-import-old",
                tenant_id="tenant-source-a",
                source="old-bank",
                filename="old.csv",
                file_format="csv",
                object_key="tenant-source-a/source-import-old.csv",
                status="completed",
                records_received=1,
                records_valid=1,
                records_failed=0,
                created_at=now - timedelta(days=31),
                completed_at=now - timedelta(days=31),
            ),
            dashboard.ImportJob(
                id="source-import-other-tenant",
                tenant_id="tenant-source-b",
                source="other-tenant-source",
                filename="other.csv",
                file_format="csv",
                object_key="tenant-source-b/source-import-other.csv",
                status="completed",
                records_received=1,
                records_valid=1,
                records_failed=0,
                created_at=now,
                completed_at=now,
            ),
        ])
        session.commit()

    response = dashboard.app.test_client().get("/api/v1/imports/source-activity")

    assert response.status_code == 200
    payload = response.get_json()
    assert payload["tenant_id"] == "tenant-source-a"
    assert payload["window_days"] == 30
    assert payload["freshness_evaluated"] is False
    assert "no freshness SLA is evaluated" in payload["freshness_note"]
    assert [item["source"] for item in payload["items"]] == ["mpesa"]
    assert payload["items"][0]["total_imports"] == 2
    assert payload["items"][0]["completed_imports"] == 1
    assert payload["items"][0]["failed_imports"] == 1
    assert payload["items"][0]["active_imports"] == 0
    assert payload["items"][0]["latest_successful_import_at"].endswith("+00:00")


def test_source_health_returns_paginated_safe_provider_status_for_authenticated_tenant(
    dashboard_api,
    monkeypatch,
):
    from types import SimpleNamespace

    dashboard = dashboard_api
    principal = SimpleNamespace(tenant_id="tenant-source-a", organization_id=None)
    monkeypatch.setattr(dashboard, "get_current_user", lambda: principal)
    monkeypatch.setattr("auth_rbac.get_current_user", lambda: principal)
    now = datetime.now(UTC)

    with dashboard.transaction_event_store.Session() as session:
        session.add_all([
            dashboard.PaymentProvider(
                id="provider-source-a",
                tenant_id="tenant-source-a",
                name="Bank connection",
                provider_type="bank",
                status="active",
                connection_status="connected",
                connection_checked_at=now,
                health_status="healthy",
                health_details={"token": "must-not-be-returned"},
            ),
            dashboard.PaymentProvider(
                id="provider-source-a2",
                tenant_id="tenant-source-a",
                name="Wallet connection",
                provider_type="wallet",
                status="active",
                connection_status="unknown",
                health_status="unknown",
                health_details={"provider_error": "must-not-be-returned"},
            ),
            dashboard.PaymentProvider(
                id="provider-source-b",
                tenant_id="tenant-source-b",
                name="Other tenant connection",
                provider_type="bank",
                status="active",
                connection_status="connected",
                health_status="healthy",
            ),
        ])
        session.commit()

    client = dashboard.app.test_client()
    first_page = client.get("/api/v1/sources/health?page=1&per_page=1")
    assert first_page.status_code == 200
    payload = first_page.get_json()
    assert payload["total"] == 2
    assert payload["page"] == 1
    assert payload["items"][0]["id"] == "provider-source-a"
    assert payload["items"][0]["status_recorded_at"].endswith("+00:00")
    assert "health_details" not in payload["items"][0]
    assert "must-not-be-returned" not in first_page.get_data(as_text=True)
    second_page = client.get("/api/v1/sources/health?page=2&per_page=1")
    assert second_page.get_json()["items"][0]["id"] == "provider-source-a2"
    assert client.get("/api/v1/sources/health?per_page=101").status_code == 400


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


def test_batch_import_route_forwards_column_mapping_id(dashboard_api, monkeypatch):
    from types import SimpleNamespace

    dashboard = dashboard_api
    client = dashboard.app.test_client()
    monkeypatch.setattr(
        dashboard,
        "get_current_user",
        lambda: SimpleNamespace(tenant_id="tenant-upload", user_id="user-upload"),
    )
    monkeypatch.setattr(dashboard, "get_correlation_id", lambda: "request-correlation-test")
    captured = {}

    class CapturingImportService:
        def submit(self, session, **kwargs):
            captured.update(kwargs)
            return SimpleNamespace(
                id="import-mapped-1",
                tenant_id=kwargs["tenant_id"],
                source=kwargs["source"],
                filename=kwargs["filename"],
                status="queued",
                records_received=0,
                records_valid=0,
                records_failed=0,
                submission_correlation_id=kwargs["correlation_id"],
                column_mapping_id=kwargs["column_mapping_id"],
                column_mapping_version=4,
                validation_rule_snapshots=[
                    {
                        "id": rule_id,
                        "version": kwargs["validation_rule_versions"][index],
                        "payload": {},
                    }
                    for index, rule_id in enumerate(kwargs["validation_rule_ids"])
                ],
                idempotent_replay=False,
            )

    monkeypatch.setattr(dashboard, "batch_import_service", CapturingImportService())
    missing_key = client.post(
        "/api/v1/imports",
        data={
            "source": "bank",
            "column_mapping_id": "mapping-4",
            "column_mapping_version": "4",
            "validation_rule_ids": ["rule-5"],
            "validation_rule_versions": ["2"],
            "file": (io.BytesIO(b"Reference,Amount\nTX-1,12.00\n"), "statement.csv"),
        },
        content_type="multipart/form-data",
    )
    assert missing_key.status_code == 400
    assert missing_key.json["error"] == "idempotency_key_required"
    assert captured == {}
    mismatched_versions = client.post(
        "/api/v1/imports",
        data={
            "source": "bank",
            "column_mapping_id": "mapping-4",
            "validation_rule_ids": ["rule-5", "rule-6"],
            "validation_rule_versions": ["2"],
            "file": (io.BytesIO(b"Reference,Amount\nTX-1,12.00\n"), "statement.csv"),
        },
        headers={"Idempotency-Key": "mapped-import-request-2"},
        content_type="multipart/form-data",
    )
    assert mismatched_versions.status_code == 400
    assert mismatched_versions.json["error"] == "invalid_validation_rule_versions"
    assert captured == {}
    response = client.post(
        "/api/v1/imports",
        data={
            "source": "bank",
            "column_mapping_id": "mapping-4",
            "column_mapping_version": "4",
            "validation_rule_ids": ["rule-5"],
            "validation_rule_versions": ["2"],
            "file": (io.BytesIO(b"Reference,Amount\nTX-1,12.00\n"), "statement.csv"),
        },
        headers={"Idempotency-Key": "mapped-import-request-1"},
        content_type="multipart/form-data",
    )
    assert response.status_code == 202
    assert captured["tenant_id"] == "tenant-upload"
    assert captured["uploader_user_id"] == "user-upload"
    assert captured["file_size"] == len(b"Reference,Amount\nTX-1,12.00\n")
    assert captured["correlation_id"] == "request-correlation-test"
    assert captured["column_mapping_id"] == "mapping-4"
    assert captured["column_mapping_version"] == 4
    assert captured["validation_rule_ids"] == ["rule-5"]
    assert captured["validation_rule_versions"] == [2]
    assert captured["idempotency_key"] == "mapped-import-request-1"
    assert response.json["column_mapping_id"] == "mapping-4"
    assert response.json["column_mapping_version"] == 4
    assert response.json["submission_correlation_id"] == "request-correlation-test"
    assert response.json["validation_rules"] == [{"id": "rule-5", "version": 2}]

    class StaleDraftImportService:
        def submit(self, session, **kwargs):
            raise dashboard.BatchImportDraftConflictError(
                "validation rule draft changed; refresh and select it again"
            )

    monkeypatch.setattr(dashboard, "batch_import_service", StaleDraftImportService())
    stale_response = client.post(
        "/api/v1/imports",
        data={
            "source": "bank",
            "column_mapping_id": "mapping-4",
            "column_mapping_version": "4",
            "file": (io.BytesIO(b"Reference,Amount\nTX-1,12.00\n"), "statement.csv"),
        },
        headers={"Idempotency-Key": "mapped-import-request-3"},
        content_type="multipart/form-data",
    )
    assert stale_response.status_code == 409
    assert stale_response.json["error"] == "draft_version_conflict"


def test_unsupported_import_format_queues_rejection_notice_to_verified_uploader(
    dashboard_api,
    monkeypatch,
):
    from types import SimpleNamespace

    from communications.models import CommunicationNotification, CommunicationOutboxEntry

    dashboard = dashboard_api
    with dashboard._open_session() as session:
        session.add(dashboard.UserAccount(
            id="unsupported-format-uploader",
            tenant_id="tenant-upload",
            username="Upload owner",
            email="UPLOAD@EXAMPLE.COM",
            attributes={"email_verified": True},
            status="active",
        ))
        session.add(dashboard.Organization(
            id="unsupported-format-organization",
            tenant_id="tenant-upload",
            name="Upload Organization",
            slug="upload-organization",
            owner_user_id="unsupported-format-uploader",
            status="active",
            settings={},
        ))
        session.commit()
    monkeypatch.setattr(
        dashboard,
        "get_current_user",
        lambda: SimpleNamespace(
            tenant_id="tenant-upload",
            user_id="unsupported-format-uploader",
        ),
    )

    response = dashboard.app.test_client().post(
        "/api/v1/imports",
        data={"file": (io.BytesIO(b'{"records":[]}'), "statement.json")},
        content_type="multipart/form-data",
    )

    assert response.status_code == 400
    assert response.json["error"] == "invalid_import"
    with dashboard._open_session() as session:
        notification = session.query(CommunicationNotification).filter_by(
            tenant_id="tenant-upload",
            template_id="email.catalog.data_upload_rejected",
        ).one()
        outbox = session.query(CommunicationOutboxEntry).filter_by(
            notification_id=notification.id,
        ).one()
        assert notification.recipient == "upload@example.com"
        assert notification.status == "queued"
        assert "statement.json" in notification.metadata_json["text"]
        assert "Unsupported file format (JSON)." in notification.metadata_json["text"]
        assert "CSV (.csv) is currently supported." in notification.metadata_json["text"]
        assert outbox.status == "pending"


def test_reconciliation_results_collection_is_paginated_filtered_and_tenant_scoped(
    dashboard_api,
    monkeypatch,
):
    from datetime import datetime

    from models import Organization, ReconciliationMatch

    client = dashboard_api.app.test_client()
    assert _create(client, "tenant-a", "txn-a", "reconciliation-link-a").status_code == 200
    assert _create(client, "tenant-a", "txn-b", "reconciliation-link-other-tenant").status_code == 200
    duplicate_transaction_reference = dashboard_api.Transaction(
        id="txn-a-other-account",
        trans_id="txn-ambiguous",
        tenant_id="tenant-a",
        provider_account_id="600001",
        provider="mpesa",
        idempotency_key="txn-ambiguous-other",
        provider_transaction_id="provider-txn-ambiguous-other",
        trans_amount=25,
        currency="KES",
        msisdn="254700000000",
        business_short_code="600001",
        trans_time="20260913120000",
        raw_payload={},
    )
    primary_transaction_reference = dashboard_api.Transaction(
        id="txn-ambiguous-primary",
        trans_id="txn-ambiguous",
        tenant_id="tenant-a",
        provider_account_id="600000",
        provider="mpesa",
        idempotency_key="txn-ambiguous-primary",
        provider_transaction_id="provider-txn-ambiguous-primary",
        trans_amount=25,
        currency="KES",
        msisdn="254700000000",
        business_short_code="600000",
        trans_time="20260913120000",
        raw_payload={},
    )
    with dashboard_api.transaction_event_store.Session() as session:
        session.add_all([duplicate_transaction_reference, primary_transaction_reference])
        session.commit()
        transaction_record_id = session.query(dashboard_api.Transaction.id).filter_by(
            tenant_id="tenant-a",
            trans_id="txn-a",
        ).scalar()
    assert transaction_record_id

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
            ReconciliationMatch(
                id="match-ambiguous", tenant_id="tenant-a",
                transaction_id="txn-ambiguous", matched_record=None,
                matching_rules=[], match_score=0.0,
                match_timestamp=datetime.now(UTC), engine_version="test",
                status="UNMATCHED", processing_latency_ms=18.0,
            ),
        ])
        session.commit()
    finally:
        session.close()

    from auth_rbac import AuthRBAC
    from auth_seed import seed_account

    seed_account(dashboard_api.SessionLocal, user_id="outcome-reader-a", tenant_id="tenant-a", roles=["analyst"])
    seed_account(dashboard_api.SessionLocal, user_id="outcome-reader-b", tenant_id="tenant-b", roles=["analyst"])
    session = dashboard_api.SessionLocal()
    try:
        for tenant_id in ("tenant-a", "tenant-b"):
            organization = session.query(Organization).filter_by(tenant_id=tenant_id).one()
            organization.settings = {"activation": {"status": "ACTIVE"}}
        session.commit()
    finally:
        session.close()
    token_a = AuthRBAC.generate_token(
        user_id="outcome-reader-a",
        username="outcome-reader-a",
        tenant_id="tenant-a",
        roles=["analyst"],
    )
    token_b = AuthRBAC.generate_token(
        user_id="outcome-reader-b",
        username="outcome-reader-b",
        tenant_id="tenant-b",
        roles=["analyst"],
    )
    monkeypatch.setenv("PESAGUARD_API_AUTH_REQUIRED", "1")
    headers_a = {"Authorization": f"Bearer {token_a}", "X-Tenant-ID": "tenant-a"}
    headers_b = {"Authorization": f"Bearer {token_b}", "X-Tenant-ID": "tenant-b"}

    response = client.get(
        "/api/v1/reconciliation/results?status=MATCHED&page=1&per_page=1",
        headers=headers_a,
    )
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["total"] == 1
    assert payload["page"] == 1
    assert payload["per_page"] == 1
    assert payload["items"][0]["transaction_id"] == "txn-a"
    assert payload["items"][0]["transaction_record_id"] == transaction_record_id
    assert payload["items"][0]["status"] == "MATCHED"
    assert payload["items"][0]["has_matched_record"] is True
    assert "matched_record" not in payload["items"][0]

    hidden = client.get("/api/v1/reconciliation/results", headers=headers_b)
    assert hidden.status_code == 200
    assert hidden.get_json()["total"] == 1
    assert hidden.get_json()["items"][0]["transaction_id"] == "txn-b"
    assert hidden.get_json()["items"][0]["transaction_record_id"] is None

    candidates = client.get(
        "/api/v1/reconciliation/results?status=UNMATCHED,PARTIAL,MISMATCH&transaction_id=txn-c",
        headers=headers_a,
    )
    assert candidates.status_code == 200
    assert candidates.get_json()["total"] == 1
    assert candidates.get_json()["items"][0]["transaction_id"] == "txn-c"

    ambiguous = client.get(
        "/api/v1/reconciliation/results?transaction_id=txn-ambiguous",
        headers=headers_a,
    )
    assert ambiguous.status_code == 200
    assert ambiguous.get_json()["items"][0]["transaction_record_id"] is None

    invalid = client.get("/api/v1/reconciliation/results?status=SETTLED", headers=headers_a)
    assert invalid.status_code == 400
    assert invalid.get_json()["error"] == "invalid_status_filter"


def test_reconciliation_summary_is_tenant_scoped_and_uses_persisted_outcomes(dashboard_api):
    from models import ReconciliationMatch

    client = dashboard_api.app.test_client()
    now = datetime.now(UTC)
    with dashboard_api.transaction_event_store.Session() as session:
        session.add_all([
            ReconciliationMatch(
                id="summary-match-a", tenant_id="tenant-summary-a",
                transaction_id="summary-tx-a", matched_record=None,
                matching_rules=["amount_exact"], match_score=1,
                match_timestamp=now, engine_version="test",
                status="MATCHED", processing_latency_ms=12.5, created_at=now,
            ),
            ReconciliationMatch(
                id="summary-partial-a", tenant_id="tenant-summary-a",
                transaction_id="summary-tx-partial-a", matched_record=None,
                matching_rules=[], match_score=0.5,
                match_timestamp=now, engine_version="test",
                status="PARTIAL", processing_latency_ms=18,
                created_at=now,
            ),
            ReconciliationMatch(
                id="summary-match-b", tenant_id="tenant-summary-b",
                transaction_id="summary-tx-b", matched_record=None,
                matching_rules=[], match_score=1,
                match_timestamp=now, engine_version="test",
                status="MATCHED", processing_latency_ms=1, created_at=now,
            ),
        ])
        session.commit()

    response = client.get(
        "/api/v1/reconciliation/summary?days=7",
        headers={"X-Tenant-ID": "tenant-summary-a"},
    )
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["total"] == 2
    assert payload["status_counts"]["MATCHED"] == 1
    assert payload["status_counts"]["PARTIAL"] == 1
    assert payload["match_rate"] == 50.0
    assert len(payload["series"]) == 7
    assert sum(day["total"] for day in payload["series"]) == 2

    other_tenant = client.get(
        "/api/v1/reconciliation/summary?days=7",
        headers={"X-Tenant-ID": "tenant-summary-b"},
    )
    assert other_tenant.status_code == 200
    assert other_tenant.get_json()["total"] == 1

    invalid_window = client.get(
        "/api/v1/reconciliation/summary?days=8",
        headers={"X-Tenant-ID": "tenant-summary-a"},
    )
    assert invalid_window.status_code == 400
    assert invalid_window.get_json()["error"] == "invalid_window"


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

    def submit(
        _session,
        *,
        tenant_id,
        source,
        filename,
        content,
        correlation_id=None,
        column_mapping_id=None,
        column_mapping_version=None,
        validation_rule_ids=None,
        validation_rule_versions=None,
        idempotency_key=None,
        uploader_user_id=None,
        file_size=None,
    ):
        captured.update(
            tenant_id=tenant_id,
            source=source,
            filename=filename,
            content=content.read(),
            correlation_id=correlation_id,
            column_mapping_id=column_mapping_id,
            column_mapping_version=column_mapping_version,
            validation_rule_ids=validation_rule_ids,
            validation_rule_versions=validation_rule_versions,
            idempotency_key=idempotency_key,
            uploader_user_id=uploader_user_id,
            file_size=file_size,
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
            submission_correlation_id=correlation_id,
            column_mapping_id=column_mapping_id,
            column_mapping_version=None,
            validation_rule_snapshots=None,
        )

    monkeypatch.setattr(
        dashboard,
        "get_current_user",
        lambda: SimpleNamespace(tenant_id="tenant-upload", user_id="user-upload"),
    )
    monkeypatch.setattr(
        "auth_rbac.get_current_user",
        lambda: SimpleNamespace(tenant_id="tenant-upload", user_id="user-upload"),
    )
    monkeypatch.setattr(dashboard.batch_import_service, "submit", submit)
    upload = b"x" * (1024 * 1024 + 1)

    response = dashboard.app.test_client().post(
        "/api/v1/imports",
        data={"file": (io.BytesIO(upload), "statement.csv")},
        content_type="multipart/form-data",
    )

    assert response.status_code == 202
    assert captured["tenant_id"] == "tenant-upload"
    assert captured["uploader_user_id"] == "user-upload"
    assert captured["file_size"] == len(upload)
    assert response.json["submission_correlation_id"] == captured["correlation_id"]
    assert captured["content"] == upload
