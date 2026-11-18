"""Contract tests for public website submissions."""

import os
import uuid

import pytest

from pesaguard_backend_pipeline.api import dashboard_app
from pesaguard_backend_pipeline.public_submissions import PublicSubmission


@pytest.fixture(autouse=True)
def public_submission_tables(monkeypatch):
    monkeypatch.setenv("PESAGUARD_PUBLIC_SUBMISSIONS_NOTIFY_EMAIL", "ops@example.test")
    PublicSubmission.__table__.create(bind=dashboard_app.primary_engine, checkfirst=True)
    from pesaguard_backend_pipeline.communications.models import (
        CommunicationNotification,
        CommunicationOutboxEntry,
    )
    CommunicationNotification.__table__.create(bind=dashboard_app.primary_engine, checkfirst=True)
    CommunicationOutboxEntry.__table__.create(bind=dashboard_app.primary_engine, checkfirst=True)
    session = dashboard_app.SessionLocal(read_only=False)
    try:
        existing_notification_ids = {
            row[0] for row in session.query(CommunicationNotification.id).all()
        }
        existing_submission_ids = {
            row[0] for row in session.query(PublicSubmission.id).all()
        }
    finally:
        session.close()

    yield

    # Remove only records created by this fixture. The test database is shared
    # with other backend tests, so deleting whole communications tables would
    # make this suite order-dependent and could erase unrelated test data.
    session = dashboard_app.SessionLocal(read_only=False)
    try:
        created_notification_ids = [
            row[0]
            for row in session.query(CommunicationNotification.id).all()
            if row[0] not in existing_notification_ids
        ]
        if created_notification_ids:
            session.query(CommunicationOutboxEntry).filter(
                CommunicationOutboxEntry.notification_id.in_(created_notification_ids)
            ).delete(synchronize_session=False)
            session.query(CommunicationNotification).filter(
                CommunicationNotification.id.in_(created_notification_ids)
            ).delete(synchronize_session=False)

        created_submission_ids = [
            row[0]
            for row in session.query(PublicSubmission.id).all()
            if row[0] not in existing_submission_ids
        ]
        if created_submission_ids:
            session.query(PublicSubmission).filter(
                PublicSubmission.id.in_(created_submission_ids)
            ).delete(synchronize_session=False)
        session.commit()
    finally:
        session.close()


def _post(path, payload, key=None):
    return dashboard_app.app.test_client().post(
        path,
        json=payload,
        headers={"Idempotency-Key": key or str(uuid.uuid4())},
    )


def test_contact_submission_persists_and_queues_notifications():
    response = _post("/contact", {
        "full_name": "Test Contact",
        "work_email": "contact@example.test",
        "organization": "Example SACCO",
        "subject": "M-Pesa integration",
        "message": "I would like to understand the reconciliation workflow.",
    })
    assert response.status_code == 201
    assert response.json["status"] == "received"
    assert response.json["reference"].startswith("PG-")

    session = dashboard_app.SessionLocal(read_only=False)
    try:
        record = session.query(PublicSubmission).filter_by(reference=response.json["reference"]).one()
        assert record.payload["work_email"] == "contact@example.test"
        notification_ids = [
            row[0]
            for row in session.query(CommunicationNotification.idempotency_key).filter(
                CommunicationNotification.idempotency_key.in_([
                    f"public-submission:{record.reference}:internal",
                    f"public-submission:{record.reference}:receipt",
                ])
            ).all()
        ]
        assert len(notification_ids) == 2
        assert session.query(CommunicationOutboxEntry).filter(
            CommunicationOutboxEntry.notification_id.in_(notification_ids)
        ).count() == 2
    finally:
        session.close()


def test_idempotent_replay_returns_original_reference():
    key = str(uuid.uuid4())
    payload = {
        "full_name": "Test Contact",
        "work_email": "contact@example.test",
        "subject": "General enquiry",
        "message": "I would like to understand the reconciliation workflow.",
    }
    first = _post("/contact", payload, key)
    replay = _post("/contact", payload, key)
    assert first.status_code == 201
    assert replay.status_code == 200
    assert replay.json["reference"] == first.json["reference"]


def test_reusing_idempotency_key_with_different_payload_conflicts():
    key = str(uuid.uuid4())
    first = _post("/contact", {
        "full_name": "Test Contact",
        "work_email": "contact@example.test",
        "subject": "General enquiry",
        "message": "This is the first valid message.",
    }, key)
    second = _post("/contact", {
        "full_name": "Test Contact",
        "work_email": "contact@example.test",
        "subject": "Product information",
        "message": "This is a different valid message.",
    }, key)
    assert first.status_code == 201
    assert second.status_code == 409


@pytest.mark.parametrize("path,payload", [
    ("/contact", {"full_name": "A", "work_email": "bad", "subject": "Question", "message": "Long enough message"}),
    ("/sales/enquiries", {"full_name": "Test", "work_email": "test@example.test"}),
    ("/sales/demo-requests", {"full_name": "Test", "work_email": "test@example.test"}),
    ("/support/tickets", {"full_name": "Test", "work_email": "test@example.test"}),
])
def test_invalid_public_submissions_are_rejected(path, payload):
    response = _post(path, payload)
    assert response.status_code == 400


@pytest.mark.parametrize("path,payload", [
    ("/sales/enquiries", {
        "full_name": "Sales Contact",
        "work_email": "sales@example.test",
        "organization": "Example SACCO",
        "organization_type": "SACCO",
        "areas_of_interest": ["Transaction reconciliation"],
    }),
    ("/sales/demo-requests", {
        "full_name": "Demo Contact",
        "work_email": "demo@example.test",
        "organization": "Example Merchant",
        "organization_type": "Merchant",
        "areas_of_interest": ["M-Pesa integration"],
    }),
    ("/support/tickets", {
        "full_name": "Support Contact",
        "work_email": "support@example.test",
        "organization": "Example SACCO",
        "issue_category": "API and webhooks",
        "priority": "critical",
        "subject": "Integration issue",
        "message": "We need help investigating an integration issue.",
    }),
])
def test_sales_demo_and_support_submissions_are_accepted(path, payload):
    response = _post(path, payload)
    assert response.status_code == 201
    assert response.json["status"] == "received"
    session = dashboard_app.SessionLocal(read_only=False)
    try:
        record = session.query(PublicSubmission).filter_by(reference=response.json["reference"]).one()
        assert record.payload["work_email"] == payload["work_email"]
    finally:
        session.close()


def test_public_submission_rejects_non_json_content():
    response = dashboard_app.app.test_client().post(
        "/contact",
        data="not-json",
        headers={"Content-Type": "text/plain", "Idempotency-Key": str(uuid.uuid4())},
    )
    assert response.status_code == 415


def test_contact_accepts_message_at_website_maximum_length():
    response = _post("/contact", {
        "full_name": "Long Message Contact",
        "work_email": "long@example.test",
        "subject": "General enquiry",
        "message": "x" * 10000,
    })
    assert response.status_code == 201


def test_honeypot_submission_is_rejected_without_persistence():
    response = _post("/contact", {
        "full_name": "Bot Contact",
        "work_email": "bot@example.test",
        "subject": "General enquiry",
        "message": "This is a sufficiently long message.",
        "website": "https://spam.invalid",
    })
    assert response.status_code == 400
    assert response.json["error"] == "invalid_request"


def test_public_form_cors_preflight_is_allowed_without_bearer_auth(monkeypatch):
    origin = "https://pesaguard.co.ke"
    monkeypatch.setenv("PESAGUARD_CORS_ALLOWED_ORIGINS", origin)
    response = dashboard_app.app.test_client().options(
        "/contact",
        headers={
            "Origin": origin,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type,idempotency-key",
        },
    )
    assert response.status_code in (200, 204)
    assert response.headers.get("Access-Control-Allow-Origin") == origin
    assert "POST" in response.headers.get("Access-Control-Allow-Methods", "")
    assert "Idempotency-Key" in response.headers.get("Access-Control-Allow-Headers", "")


def test_public_submission_requires_idempotency_key():
    response = dashboard_app.app.test_client().post(
        "/contact",
        json={
            "full_name": "Test Contact",
            "work_email": "contact@example.test",
            "subject": "Question",
            "message": "A sufficiently long message.",
        },
    )
    assert response.status_code == 400
