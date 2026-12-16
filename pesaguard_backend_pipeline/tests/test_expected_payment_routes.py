from datetime import UTC, datetime
from decimal import Decimal
from types import SimpleNamespace

import pytest
from flask import Flask
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import expected_payment_routes
from models import (
    Base,
    ExpectedLedgerEntry,
    ExpectedPaymentChange,
    Organization,
    OrganizationMembership,
    Transaction,
)
from workflow_models import ManualMatchAssociation


@pytest.fixture()
def expected_payment_client(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'expected-payments.db'}")
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)
    principal = SimpleNamespace(
        user_id="owner-a",
        tenant_id="tenant-a",
        organization_id="organization-a",
    )
    monkeypatch.setattr(expected_payment_routes, "get_current_user", lambda: principal)
    monkeypatch.setattr(
        expected_payment_routes,
        "require_auth",
        lambda *_args, **_kwargs: lambda handler: handler,
    )
    app = Flask(__name__)
    app.register_blueprint(
        expected_payment_routes.create_expected_payment_blueprint(session_factory)
    )
    app.config.update(TESTING=True)

    with session_factory() as session:
        for organization_id in ("organization-a", "organization-b"):
            session.add(Organization(
                id=organization_id,
                tenant_id="tenant-a",
                name=organization_id,
                slug=organization_id,
                status="active",
                settings={},
            ))
        session.add_all([
            OrganizationMembership(
                id="membership-owner-a",
                tenant_id="tenant-a",
                organization_id="organization-a",
                user_id="owner-a",
                role="owner",
                active=True,
            ),
            OrganizationMembership(
                id="membership-owner-b",
                tenant_id="tenant-a",
                organization_id="organization-b",
                user_id="owner-a",
                role="owner",
                active=True,
            ),
            OrganizationMembership(
                id="membership-analyst",
                tenant_id="tenant-a",
                organization_id="organization-a",
                user_id="analyst-a",
                role="analyst",
                active=True,
            ),
        ])
        session.commit()

    with app.test_client() as client:
        yield client, session_factory, principal
    engine.dispose()


def _payment_payload(**overrides):
    return {
        "reference": "Invoice-2026-001",
        "payer_phone": "0712345678",
        "expected_amount": "100.00",
        "currency": "KES",
        "expected_at": "2026-03-01T10:00:00+03:00",
        "due_at": "2026-03-05",
        "customer_name": "Test Customer",
        **overrides,
    }


def _create_payment(client, **overrides):
    response = client.post(
        "/api/v1/expected-payments",
        json=_payment_payload(**overrides),
    )
    assert response.status_code == 201
    return response.get_json()


def _add_reconciled_transaction(session, transaction_id, amount):
    session.add(Transaction(
        id=transaction_id,
        trans_id=transaction_id,
        tenant_id="tenant-a",
        organization_id="organization-a",
        provider_account_id="paybill-a",
        provider="mpesa",
        provider_transaction_id=f"receipt-{transaction_id}",
        trans_amount=Decimal(amount),
        currency="KES",
        msisdn="254712345678",
        business_short_code="600000",
        trans_time="20260301100000",
        raw_payload={"TransID": transaction_id},
        status="RECONCILED",
        created_at=datetime.now(UTC),
    ))
    session.commit()


def test_create_validates_duplicate_reference_and_records_creation(expected_payment_client):
    client, session_factory, _principal = expected_payment_client
    created = _create_payment(client)
    assert created["reference"] == "Invoice-2026-001"
    assert created["expected_amount"] == "100.00"
    assert created["status"] == "pending"
    assert created["source"] == "manual"

    duplicate = client.post(
        "/api/v1/expected-payments",
        json=_payment_payload(reference=" invoice-2026-001 "),
    )
    assert duplicate.status_code == 409

    with session_factory() as session:
        payment = session.query(ExpectedLedgerEntry).one()
        assert payment.organization_id == "organization-a"
        assert payment.due_at.isoformat() == "2026-03-05"
        assert session.query(ExpectedPaymentChange).filter_by(
            expected_payment_id=payment.id,
            action="created",
            actor_id="owner-a",
        ).count() == 1
        assert session.query(Transaction).count() == 0


def test_create_accepts_e164_payer_phone(expected_payment_client):
    client, _session_factory, _principal = expected_payment_client
    created = _create_payment(
        client,
        reference="E164 payment reference",
        payer_phone="+254712345678",
    )

    assert created["payer_phone"] == "254712345678"
    assert created["status"] == "pending"


def test_create_normalizes_phone_uses_organization_timezone_and_defaults_method(expected_payment_client):
    client, session_factory, _principal = expected_payment_client
    with session_factory() as session:
        organization = session.query(Organization).filter_by(
            id="organization-a",
            tenant_id="tenant-a",
        ).one()
        organization.settings = {"time_zone": "Africa/Nairobi"}
        session.commit()

    response = client.post(
        "/api/v1/expected-payments",
        json={
            "reference": "Date-only reference",
            "expected_amount": "250.00",
            "currency": "KES",
            "expected_at": "2026-03-01",
            "payer_phone": "0712 345 678",
        },
    )

    assert response.status_code == 201
    created = response.get_json()
    assert created["expected_at"] == "2026-02-28T21:00:00+00:00"
    assert created["due_at"] == "2026-03-01"
    assert created["payer_phone"] == "254712345678"
    assert created["payment_method"] == "mpesa"
    assert created["customer_name"] is None
    assert created["status"] == "pending"
    assert created["has_allocations"] is False
    with session_factory() as session:
        payment = session.query(ExpectedLedgerEntry).filter_by(
            expected_reference="Date-only reference",
        ).one()
        assert payment.import_id is None
        assert payment.source_type == "manual"
        assert session.query(Transaction).count() == 0


@pytest.mark.parametrize(
    "overrides",
    [
        {"payer_phone": ""},
        {"payer_phone": "not-a-phone"},
        {"payment_method": "crypto"},
    ],
)
def test_create_rejects_missing_or_invalid_phone_and_payment_method(
    expected_payment_client,
    overrides,
):
    client, _session_factory, _principal = expected_payment_client
    payload = _payment_payload(**overrides)
    if "payer_phone" in overrides and overrides["payer_phone"] == "":
        payload.pop("payer_phone")
    response = client.post("/api/v1/expected-payments", json=payload)
    assert response.status_code == 400


@pytest.mark.parametrize(
    "overrides",
    [
        {"expected_amount": "0"},
        {"expected_amount": "10.999"},
        {"due_at": "2026-02-28"},
        {"expected_at": "2026-03-01T10:00:00+99:99"},
    ],
)
def test_create_rejects_invalid_amount_dates_and_timezone(expected_payment_client, overrides):
    client, _session_factory, _principal = expected_payment_client
    response = client.post(
        "/api/v1/expected-payments",
        json=_payment_payload(**overrides),
    )
    assert response.status_code == 400


def test_reads_are_organization_scoped_and_mutations_require_owner(expected_payment_client):
    client, _session_factory, principal = expected_payment_client
    created = _create_payment(client)
    owner_update = client.patch(
        f"/api/v1/expected-payments/{created['id']}",
        json={"version": created["version"], "internal_notes": "Private review note"},
    )
    assert owner_update.status_code == 200
    assert owner_update.get_json()["internal_notes"] == "Private review note"

    principal.organization_id = "organization-b"
    assert client.get(
        f"/api/v1/expected-payments/{created['id']}"
    ).status_code == 404

    principal.organization_id = "organization-a"
    principal.user_id = "analyst-a"
    read_response = client.get(
        f"/api/v1/expected-payments/{created['id']}"
    )
    assert read_response.status_code == 200
    assert read_response.get_json()["internal_notes"] is None
    update_response = client.patch(
        f"/api/v1/expected-payments/{created['id']}",
        json={"version": created["version"], "description": "Not permitted"},
    )
    assert update_response.status_code == 403


def test_updates_use_optimistic_version_and_allocations_derive_partial_and_overpaid_state(
    expected_payment_client,
):
    client, session_factory, _principal = expected_payment_client
    created = _create_payment(client)
    updated = client.patch(
        f"/api/v1/expected-payments/{created['id']}",
        json={"version": created["version"], "description": "Updated terms"},
    )
    assert updated.status_code == 200
    assert updated.get_json()["version"] == created["version"] + 1
    stale_update = client.patch(
        f"/api/v1/expected-payments/{created['id']}",
        json={"version": created["version"], "description": "Stale terms"},
    )
    assert stale_update.status_code == 409

    with session_factory() as session:
        _add_reconciled_transaction(session, "receipt-one", "15.00")
        _add_reconciled_transaction(session, "receipt-two", "95.00")

    first = client.post(
        f"/api/v1/expected-payments/{created['id']}/allocations",
        json={"transaction_id": "receipt-one", "amount": "15.00"},
    )
    assert first.status_code == 201
    assert first.get_json()["status"] == "partially_paid"
    assert first.get_json()["outstanding_amount"] == "85.00"

    repeated = client.post(
        f"/api/v1/expected-payments/{created['id']}/allocations",
        json={"transaction_id": "receipt-one", "amount": "15.00"},
    )
    assert repeated.status_code == 200

    second = client.post(
        f"/api/v1/expected-payments/{created['id']}/allocations",
        json={"transaction_id": "receipt-two", "amount": "95.00"},
    )
    assert second.status_code == 201
    body = second.get_json()
    assert body["status"] == "overpaid"
    assert body["received_amount"] == "110.00"
    assert body["outstanding_amount"] == "0.00"
    assert body["overpayment_amount"] == "10.00"
    assert len(body["transactions"]) == 2
    assert len([item for item in body["activity"] if item["action"] == "allocation_recorded"]) == 2


def test_allocation_requires_reconciled_transaction_in_same_organization(expected_payment_client):
    client, session_factory, principal = expected_payment_client
    created = _create_payment(client)
    with session_factory() as session:
        session.add(Transaction(
            id="unreconciled",
            trans_id="unreconciled",
            tenant_id="tenant-a",
            organization_id="organization-a",
            provider_account_id="paybill-a",
            provider="mpesa",
            provider_transaction_id="receipt-unreconciled",
            trans_amount=Decimal("100.00"),
            currency="KES",
            msisdn="254712345678",
            business_short_code="600000",
            trans_time="20260301100000",
            raw_payload={"TransID": "unreconciled"},
            status="RECEIVED",
        ))
        session.commit()

    response = client.post(
        f"/api/v1/expected-payments/{created['id']}/allocations",
        json={"transaction_id": "unreconciled", "amount": "100.00"},
    )
    assert response.status_code == 409

    principal.organization_id = "organization-b"
    hidden_transaction = client.post(
        f"/api/v1/expected-payments/{created['id']}/allocations",
        json={"transaction_id": "unreconciled", "amount": "100.00"},
    )
    assert hidden_transaction.status_code == 404


def test_details_and_totals_include_existing_reviewed_match_evidence(expected_payment_client):
    client, session_factory, _principal = expected_payment_client
    created = _create_payment(client)
    with session_factory() as session:
        _add_reconciled_transaction(session, "reviewed-receipt", "100.00")
        session.add(ManualMatchAssociation(
            id="reviewed-match",
            tenant_id="tenant-a",
            proposal_id="reviewed-proposal",
            transaction_id="reviewed-receipt",
            expected_ledger_entry_id=created["id"],
            transaction_reference="receipt-reviewed",
            expected_reference=created["reference"],
            amount="100.00",
            currency="KES",
            created_by="reviewer-one",
            reviewed_by="reviewer-two",
            review_reason="Verified against supporting records",
        ))
        session.commit()

    details = client.get(f"/api/v1/expected-payments/{created['id']}")
    assert details.status_code == 200
    body = details.get_json()
    assert body["status"] == "paid"
    assert body["received_amount"] == "100.00"
    assert len(body["transactions"]) == 1
    transaction = body["transactions"][0]
    assert {
        key: transaction[key]
        for key in ("id", "receipt", "amount", "currency", "evidence")
    } == {
        "id": "reviewed-receipt",
        "receipt": "receipt-reviewed",
        "amount": "100.00",
        "currency": "KES",
        "evidence": "reviewed_manual_match",
    }
    assert transaction["paid_at"]
    listing = client.get("/api/v1/expected-payments")
    assert listing.get_json()["summary"]["total_received"] == "100.00"


def test_analytics_buckets_local_dates_and_keeps_currencies_separate(expected_payment_client):
    client, session_factory, _principal = expected_payment_client
    with session_factory() as session:
        organization = session.query(Organization).filter_by(
            id="organization-a",
            tenant_id="tenant-a",
        ).one()
        organization.settings = {
            "time_zone": "Africa/Nairobi",
            "default_currency": "KES",
        }
        session.commit()

    partial = _create_payment(
        client,
        reference="Analytics-partial",
        expected_amount="100.00",
        expected_at="2026-03-01T23:30:00Z",
        due_at="2026-03-02",
    )
    overpaid = _create_payment(
        client,
        reference="Analytics-overpaid",
        expected_amount="200.00",
        expected_at="2026-03-02T20:00:00Z",
        due_at="2026-03-02",
    )
    _create_payment(
        client,
        reference="Analytics-usd",
        currency="USD",
        expected_amount="80.00",
        expected_at="2026-03-02T20:00:00Z",
        due_at="2026-03-02",
    )
    cancelled = _create_payment(
        client,
        reference="Analytics-cancelled",
        expected_amount="300.00",
        expected_at="2026-03-02T20:00:00Z",
        due_at="2026-03-02",
    )
    with session_factory() as session:
        _add_reconciled_transaction(session, "analytics-partial", "50.00")
        _add_reconciled_transaction(session, "analytics-overpaid", "250.00")
    assert client.post(
        f"/api/v1/expected-payments/{partial['id']}/allocations",
        json={"transaction_id": "analytics-partial", "amount": "50.00"},
    ).status_code == 201
    assert client.post(
        f"/api/v1/expected-payments/{overpaid['id']}/allocations",
        json={"transaction_id": "analytics-overpaid", "amount": "250.00"},
    ).status_code == 201
    assert client.post(
        f"/api/v1/expected-payments/{cancelled['id']}/cancel",
        json={"version": cancelled["version"], "reason": "No longer expected"},
    ).status_code == 200

    response = client.get(
        "/api/v1/expected-payments?date_from=2026-03-02&date_to=2026-03-02"
        "&analytics_currency=KES&granularity=day"
    )
    assert response.status_code == 200
    body = response.get_json()
    assert body["analytics"] == {
        "time_zone": "Africa/Nairobi",
        "currency": "KES",
        "currencies": ["KES", "USD"],
        "granularity": "day",
    }
    assert body["summary"]["total_count"] == 2
    assert body["summary"]["total_expected"] == "300.00"
    assert body["summary"]["total_received"] == "300.00"
    assert body["summary"]["outstanding"] == "50.00"
    assert body["summary"]["partial_count"] == 1
    assert body["summary"]["overpaid_count"] == 1
    assert len(body["trend"]) == 1
    assert body["trend"][0] == {
        "bucket_start": "2026-03-02",
        "bucket_end": "2026-03-02",
        "currency": "KES",
        "expected_amount": "300.00",
        "received_amount": "300.00",
        "outstanding_amount": "50.00",
        "expected_count": 2,
        "fully_paid_count": 1,
        "partially_paid_count": 1,
        "pending_count": 0,
        "overdue_count": 1,
    }

    weekly = client.get(
        "/api/v1/expected-payments?date_from=2026-03-02&date_to=2026-03-02"
        "&analytics_currency=KES&granularity=week"
    ).get_json()["trend"]
    assert len(weekly) == 1
    assert weekly[0]["bucket_start"] == "2026-03-02"
    assert weekly[0]["bucket_end"] == "2026-03-08"

    usd = client.get(
        "/api/v1/expected-payments?date_from=2026-03-02&date_to=2026-03-02"
        "&analytics_currency=USD&granularity=day"
    ).get_json()
    assert usd["summary"]["total_expected"] == "80.00"
    assert usd["trend"][0]["currency"] == "USD"


def test_analytics_returns_empty_trend_and_zero_totals_without_payments(expected_payment_client):
    client, _session_factory, _principal = expected_payment_client

    response = client.get("/api/v1/expected-payments?granularity=month")

    assert response.status_code == 200
    body = response.get_json()
    assert body["trend"] == []
    assert body["summary"]["total_count"] == 0
    assert body["summary"]["total_expected"] == "0.00"
    assert body["summary"]["total_received"] == "0.00"
    assert body["summary"]["outstanding"] == "0.00"


def test_cancel_requires_reason_and_cannot_cancel_payment_with_allocations(expected_payment_client):
    client, session_factory, _principal = expected_payment_client
    created = _create_payment(client)
    no_reason = client.post(
        f"/api/v1/expected-payments/{created['id']}/cancel",
        json={"version": created["version"], "reason": " "},
    )
    assert no_reason.status_code == 400

    with session_factory() as session:
        _add_reconciled_transaction(session, "receipt-cancel", "10.00")
    allocation = client.post(
        f"/api/v1/expected-payments/{created['id']}/allocations",
        json={"transaction_id": "receipt-cancel", "amount": "10.00"},
    )
    response = client.post(
        f"/api/v1/expected-payments/{created['id']}/cancel",
        json={
            "version": allocation.get_json()["version"],
            "reason": "Payment has evidence",
        },
    )
    assert response.status_code == 409
