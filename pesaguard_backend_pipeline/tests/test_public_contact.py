import base64
import hashlib
import hmac
import json
import time
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import onboarding_workflow_routes
import pytest
from action_audit import ActionAuditEntry
from assisted_onboarding_intake import create_assisted_onboarding_blueprint
from auth_rbac import AuthRBAC, User
from communications.models import (
    CommunicationNotification,
    CommunicationOutboxEntry,
    CommunicationWebhookEvent,
)
from communications.providers.resend import ResendEmailProvider
from flask import Flask
from models import (
    AssistedOnboardingCase,
    AssistedOnboardingRequest,
    Base,
    OnboardingSubmission,
    Organization,
    PublicContactEmailEvent,
    PublicContactEnquiry,
    PublicContactInternalNote,
    PublicContactMessage,
    UserAccount,
)
from public_contact import create_public_contact_blueprint
from public_contact_admin import create_public_contact_admin_blueprint
from public_contact_webhooks import create_public_contact_webhook_blueprint
from public_sales_support import create_public_sales_support_blueprint
from rate_limiter import RateLimiter
from sqlalchemy import create_engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from workflow_scheduler import queue_contact_sla_breach_notifications


@pytest.fixture()
def public_contact_client(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "test")
    monkeypatch.setenv("PESAGUARD_CONTACT_RECIPIENT", "team@example.com")
    monkeypatch.setenv("PESAGUARD_SALES_RECIPIENT", "sales@example.com")
    monkeypatch.setenv("PESAGUARD_SUPPORT_RECIPIENT", "support@example.com")
    monkeypatch.setenv("PESAGUARD_SECURITY_RECIPIENT", "security@example.com")
    monkeypatch.setenv(
        "PESAGUARD_CONTACT_IDEMPOTENCY_SECRET",
        "test-idempotency-secret-with-at-least-32-bytes",
    )
    import rate_limiter

    monkeypatch.setattr(
        rate_limiter,
        "_memory_limiter",
        rate_limiter.TokenBucketRateLimiter(default_max_per_minute=30),
    )
    monkeypatch.setattr(rate_limiter, "ENABLE_REDIS_RATE_LIMITING", True)

    class AllowedRedisLimiter:
        def is_allowed(self, *_args, **_kwargs):
            return True, {}

        def reserve_distinct(self, *_args, **_kwargs):
            return True, 1, 1, False

        def release_distinct(self, *_args, **_kwargs):
            return None

        def record_distinct(self, *_args, **_kwargs):
            return True

        def reset(self, *_args, **_kwargs):
            return None

    monkeypatch.setattr(rate_limiter, "_redis_limiter", AllowedRedisLimiter())
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)
    email_provider = ResendEmailProvider()

    app = Flask(__name__)
    app.config["TESTING"] = True
    app.register_blueprint(
        create_public_contact_blueprint(
            session_factory,
            email_provider=email_provider,
            submission_limiter=RateLimiter(fail_closed=False),
        )
    )
    app.register_blueprint(
        create_public_sales_support_blueprint(
            session_factory,
            email_provider=email_provider,
            submission_limiter=RateLimiter(fail_closed=False),
        )
    )
    app.register_blueprint(
        create_assisted_onboarding_blueprint(
            session_factory,
            email_provider=email_provider,
            submission_limiter=RateLimiter(fail_closed=False),
        )
    )
    with app.test_client() as client:
        yield client, session_factory, email_provider
    engine.dispose()


def valid_payload(**overrides):
    return {
        "full_name": "Test Contact",
        "work_email": "contact@example.com",
        "organization": "Example Ltd",
        "subject": "General enquiry",
        "message": "I would like to learn more about PesaGuard.",
        "website": "",
        **overrides,
    }


def valid_sales_payload(**overrides):
    return {
        "full_name": "Test Sales",
        "work_email": "sales-contact@example.com",
        "organization": "Example Ltd",
        "organization_type": "Fintech",
        "job_title": "Finance lead",
        "organization_size": "11–50 employees",
        "estimated_transaction_volume": "1,001–10,000 per month",
        "branch_count": "3",
        "areas_of_interest": ["Transaction reconciliation", "API integration"],
        "additional_information": "We are exploring a pilot.",
        "marketing_consent": False,
        "website": "",
        **overrides,
    }


def valid_support_payload(**overrides):
    return {
        "full_name": "Test Support",
        "work_email": "support-contact@example.com",
        "organization": "Example Ltd",
        "tenant_reference": "tenant-safe-ref",
        "issue_category": "API and webhooks",
        "priority": "high",
        "subject": "Webhook delivery delay",
        "message": "Webhook attempts are delayed in our test environment.",
        "external_reference": "request-123",
        "website": "",
        **overrides,
    }


def post_contact(client, key, payload, path="/public/contact"):
    return client.post(
        path,
        json=payload,
        headers={"Idempotency-Key": key},
    )


def test_contact_is_available_at_canonical_and_legacy_paths(public_contact_client):
    client, _, _provider = public_contact_client
    key = str(uuid.uuid4())
    canonical = post_contact(client, key, valid_payload(), path="/contact")
    legacy = post_contact(client, key, valid_payload())

    assert canonical.status_code == 201
    assert legacy.status_code == 201
    assert legacy.get_json()["reference"] == canonical.get_json()["reference"]


def test_contact_submission_is_persisted_and_idempotent(public_contact_client):
    client, session_factory, _provider = public_contact_client
    key = str(uuid.uuid4())
    response = post_contact(client, key, valid_payload())

    assert response.status_code == 201
    assert response.get_json()["status"] == "received"
    assert response.get_json()["reference"].startswith("PG-")

    session = session_factory()
    try:
        enquiry = session.query(PublicContactEnquiry).one()
        assert enquiry.message == "I would like to learn more about PesaGuard."
        assert enquiry.notification_sent is False
        assert enquiry.acknowledgement_sent is False
        notifications = (
            session.query(CommunicationNotification)
            .order_by(CommunicationNotification.recipient)
            .all()
        )
        assert len(notifications) == 2
        team_notification = next(
            item for item in notifications if item.recipient == "team@example.com"
        )
        acknowledgement = next(
            item for item in notifications if item.recipient == "contact@example.com"
        )
        assert team_notification.idempotency_key == f"{key}:team"
        assert team_notification.metadata_json["reply_to"] == "contact@example.com"
        assert team_notification.metadata_json["purpose"] == "public_contact_team"
        assert "https://app.pesaguard.co.ke/contact-inbox" in team_notification.metadata_json["html"]
        assert "Submitted:" in team_notification.message
        assert "Message preview: I would like to learn more about PesaGuard." in team_notification.message
        assert acknowledgement.idempotency_key == f"{key}:ack"
        assert acknowledgement.metadata_json["purpose"] == "public_contact_acknowledgement"
        assert session.query(CommunicationOutboxEntry).count() == 2
    finally:
        session.close()

    assert post_contact(client, key, valid_payload()).status_code == 201
    assert post_contact(client, key, valid_payload()).get_json()["reference"] == (
        response.get_json()["reference"]
    )
    session = session_factory()
    try:
        assert session.query(CommunicationNotification).count() == 2
        assert session.query(CommunicationOutboxEntry).count() == 2
    finally:
        session.close()
    assert post_contact(
        client,
        key,
        valid_payload(message="This content does not match the first request."),
    ).status_code == 409


def test_security_contact_routes_to_restricted_recipient(public_contact_client):
    client, session_factory, _provider = public_contact_client
    response = post_contact(
        client,
        str(uuid.uuid4()),
        valid_payload(subject="Security and compliance"),
    )
    assert response.status_code == 201
    session = session_factory()
    try:
        recipients = {
            notification.recipient
            for notification in session.query(CommunicationNotification).all()
        }
        assert recipients == {"security@example.com", "contact@example.com"}
    finally:
        session.close()


def test_security_contact_fails_closed_without_restricted_recipient(
    public_contact_client,
    monkeypatch,
):
    client, session_factory, _provider = public_contact_client
    monkeypatch.delenv("PESAGUARD_SECURITY_RECIPIENT")
    response = post_contact(
        client,
        str(uuid.uuid4()),
        valid_payload(subject="Security and compliance"),
    )
    assert response.status_code == 503
    session = session_factory()
    try:
        assert session.query(PublicContactEnquiry).count() == 0
    finally:
        session.close()


def test_sales_submission_persists_lead_and_queues_notifications(public_contact_client):
    client, session_factory, _provider = public_contact_client
    key = str(uuid.uuid4())
    response = client.post(
        "/sales/enquiries",
        json=valid_sales_payload(),
        headers={"Idempotency-Key": key},
    )

    assert response.status_code == 201
    assert response.get_json()["reference"].startswith("PG-SAL-")
    session = session_factory()
    try:
        enquiry = session.query(PublicContactEnquiry).one()
        assert enquiry.enquiry_type == "sales"
        assert enquiry.source == "website"
        assert enquiry.sales_stage == "new_lead"
        assert enquiry.details_json["areas_of_interest"] == [
            "Transaction reconciliation",
            "API integration",
        ]
        assert enquiry.details_json["marketing_consent"] is False
        assert enquiry.status == "new"
        assert session.query(PublicContactMessage).filter_by(enquiry_id=enquiry.id).count() == 1
        team_notification = session.query(CommunicationNotification).filter_by(
            recipient="sales@example.com",
        ).one()
        assert team_notification.metadata_json["public_enquiry_type"] == "sales"
        assert "PesaGuard sales enquiry" in team_notification.metadata_json["subject"]
        assert session.query(CommunicationOutboxEntry).count() == 2
    finally:
        session.close()

    replay = client.post(
        "/sales/enquiries",
        json=valid_sales_payload(),
        headers={"Idempotency-Key": key},
    )
    assert replay.status_code == 201
    assert replay.get_json()["reference"] == response.get_json()["reference"]
    session = session_factory()
    try:
        assert session.query(PublicContactEnquiry).count() == 1
        assert session.query(CommunicationOutboxEntry).count() == 2
    finally:
        session.close()


def test_demo_request_uses_sales_pipeline_and_preserves_source(public_contact_client):
    client, session_factory, _provider = public_contact_client
    response = client.post(
        "/sales/demo-requests",
        json=valid_sales_payload(),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )

    assert response.status_code == 201
    session = session_factory()
    try:
        enquiry = session.query(PublicContactEnquiry).one()
        assert enquiry.enquiry_type == "sales"
        assert enquiry.source == "request_demo"
        assert enquiry.sales_stage == "new_lead"
    finally:
        session.close()


def test_support_submission_persists_ticket_details_and_priority(public_contact_client):
    client, session_factory, _provider = public_contact_client
    subject = "Webhook delivery delay " + ("x" * 100)
    response = client.post(
        "/support/tickets",
        json=valid_support_payload(priority="critical", subject=subject),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )

    assert response.status_code == 201
    assert response.get_json()["reference"].startswith("PG-SUP-")
    session = session_factory()
    try:
        enquiry = session.query(PublicContactEnquiry).one()
        assert enquiry.enquiry_type == "support"
        assert enquiry.status == "open"
        assert enquiry.priority == "critical"
        assert enquiry.subject == subject
        assert PublicContactEnquiry.__table__.c.subject.type.length == 160
        assert enquiry.details_json["issue_category"] == "API and webhooks"
        assert enquiry.details_json["tenant_reference"] == "tenant-safe-ref"
        assert session.query(CommunicationOutboxEntry).count() == 2
        team_notification = session.query(CommunicationNotification).filter_by(
            idempotency_key=f"{enquiry.idempotency_key}:team",
        ).one()
        assert team_notification.priority == "critical"
        acknowledgement = session.query(CommunicationNotification).filter_by(
            recipient="support-contact@example.com",
        ).one()
        assert acknowledgement.metadata_json["subject"] == (
            "Your PesaGuard support ticket has been created"
        )
    finally:
        session.close()


def test_sales_and_support_validation_rejects_bad_choices_without_persistence(
    public_contact_client,
):
    client, session_factory, _provider = public_contact_client
    invalid_sales = client.post(
        "/sales/enquiries",
        json=valid_sales_payload(areas_of_interest=["Unknown"]),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    invalid_support = client.post(
        "/support/tickets",
        json=valid_support_payload(priority="emergency"),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )

    assert invalid_sales.status_code == 400
    assert "areas_of_interest" in invalid_sales.get_json()["fields"]
    assert invalid_support.status_code == 400
    assert "priority" in invalid_support.get_json()["fields"]
    session = session_factory()
    try:
        assert session.query(PublicContactEnquiry).count() == 0
        assert session.query(CommunicationOutboxEntry).count() == 0
    finally:
        session.close()


def test_concurrent_idempotent_success_keeps_its_hourly_reservation(
    public_contact_client,
):
    client, session_factory, email_provider = public_contact_client
    key = str(uuid.uuid4())
    payload = valid_payload()
    initial = client.post(
        "/public/contact",
        json=payload,
        headers={"Idempotency-Key": key},
        environ_base={"REMOTE_ADDR": "198.51.100.25"},
    )
    assert initial.status_code == 201

    class EmptyQuery:
        def filter_by(self, **_kwargs):
            return self

        def one_or_none(self):
            return None

    class RacingSession:
        def __init__(self):
            self.session = session_factory()
            self.hidden_initial_lookup = False

        def query(self, model):
            if model is PublicContactEnquiry and not self.hidden_initial_lookup:
                self.hidden_initial_lookup = True
                return EmptyQuery()
            return self.session.query(model)

        def __getattr__(self, name):
            return getattr(self.session, name)

        def commit(self):
            raise IntegrityError("INSERT", {}, RuntimeError("concurrent unique insert"))

    class ReservationLimiter:
        def __init__(self):
            self.released = []

        def reserve_distinct(self, *_args):
            return True, 1, 0, True

        def release_distinct(self, *reservation):
            self.released.append(reservation)

    limiter = ReservationLimiter()
    race_app = Flask("contact-idempotency-race")
    race_app.register_blueprint(
        create_public_contact_blueprint(
            RacingSession,
            email_provider=email_provider,
            submission_limiter=limiter,
        )
    )
    with race_app.test_client() as race_client:
        replay = race_client.post(
            "/public/contact",
            json=payload,
            headers={"Idempotency-Key": key},
            environ_base={"REMOTE_ADDR": "198.51.100.25"},
        )

    assert replay.status_code == 201
    assert replay.get_json()["reference"] == initial.get_json()["reference"]
    assert limiter.released == []


def test_idempotency_key_cannot_be_replayed_from_another_visitor(public_contact_client):
    client, session_factory, _provider = public_contact_client
    key = str(uuid.uuid4())
    payload = valid_payload()
    first = client.post(
        "/public/contact",
        json=payload,
        headers={"Idempotency-Key": key},
        environ_base={"REMOTE_ADDR": "198.51.100.10"},
    )
    replay = client.post(
        "/public/contact",
        json=payload,
        headers={"Idempotency-Key": key},
        environ_base={"REMOTE_ADDR": "198.51.100.11"},
    )

    assert first.status_code == 201
    assert replay.status_code == 409
    session = session_factory()
    try:
        assert session.query(PublicContactEnquiry).count() == 1
    finally:
        session.close()


def test_server_validation_rejects_invalid_email_and_short_message(public_contact_client):
    client, session_factory, _provider = public_contact_client

    response = post_contact(
        client,
        str(uuid.uuid4()),
        valid_payload(work_email="not-an-email", message="Short"),
    )

    assert response.status_code == 400
    assert response.get_json()["fields"] == {
        "work_email": "Enter a valid email address.",
        "message": "Use at least 10 characters.",
    }
    session = session_factory()
    try:
        assert session.query(PublicContactEnquiry).count() == 0
    finally:
        session.close()


def test_outbox_worker_delivers_contact_emails_and_updates_delivery_state(
    public_contact_client,
    monkeypatch,
):
    client, session_factory, _provider = public_contact_client
    monkeypatch.setenv("PESAGUARD_EMAIL_PROVIDER", "resend")
    key = str(uuid.uuid4())
    assert post_contact(client, key, valid_payload()).status_code == 201

    delivered = []

    def deliver(_self, request):
        delivered.append(request)
        from communications.core.interfaces import ProviderMessage

        return ProviderMessage("resend", f"resend-{len(delivered)}", "accepted")

    from communications.providers.resend import ResendEmailProvider

    monkeypatch.setattr(ResendEmailProvider, "send", deliver)
    from communications.worker import process_outbox_once

    session = session_factory()
    try:
        assert process_outbox_once(
            session,
            worker_id="contact-worker",
            publish_events=False,
        ) == 2
        enquiry = session.query(PublicContactEnquiry).one()
        assert enquiry.notification_sent is True
        assert enquiry.acknowledgement_sent is True
        assert session.query(CommunicationOutboxEntry).filter_by(status="completed").count() == 2
        notifications = session.query(CommunicationNotification).all()
        assert all(item.provider_message_id for item in notifications)
    finally:
        session.close()
    assert {email.recipient for email in delivered} == {"team@example.com", "contact@example.com"}
    assert any(email.variables["subject"] == "We received your message | PesaGuard" for email in delivered)
    assert {email.idempotency_key for email in delivered} == {
        f"{key}:team",
        f"{key}:ack",
    }


def test_resend_failure_keeps_enquiry_and_notifications_retryable(
    public_contact_client,
    monkeypatch,
):
    client, session_factory, _provider = public_contact_client
    monkeypatch.setenv("PESAGUARD_EMAIL_PROVIDER", "resend")
    key = str(uuid.uuid4())
    assert post_contact(client, key, valid_payload()).status_code == 201

    from communications.core.exceptions import TransientCommunicationError
    from communications.providers.resend import ResendEmailProvider

    def fail_delivery(_self, _request):
        raise TransientCommunicationError("email delivery failed", code="PROVIDER_UNAVAILABLE")

    monkeypatch.setattr(ResendEmailProvider, "send", fail_delivery)
    from communications.worker import process_outbox_once

    session = session_factory()
    try:
        assert process_outbox_once(
            session,
            worker_id="contact-worker-failure",
            publish_events=False,
        ) == 2
        enquiry = session.query(PublicContactEnquiry).one()
        assert enquiry.notification_sent is False
        assert enquiry.acknowledgement_sent is False
        assert session.query(CommunicationOutboxEntry).filter_by(status="retrying").count() == 2
    finally:
        session.close()

    assert post_contact(client, key, valid_payload()).status_code == 201
    session = session_factory()
    try:
        assert session.query(PublicContactEnquiry).count() == 1
        assert session.query(CommunicationNotification).count() == 2
        assert session.query(CommunicationOutboxEntry).count() == 2
    finally:
        session.close()


def test_admin_contact_workflow_is_platform_admin_only(public_contact_client):
    client, session_factory, _provider = public_contact_client
    assert post_contact(client, str(uuid.uuid4()), valid_payload()).status_code == 201
    session = session_factory()
    try:
        enquiry = session.query(PublicContactEnquiry).one()
        enquiry_id = enquiry.id
        enquiry.sla_due_at = datetime.now(UTC) - timedelta(minutes=1)
        session.add(
            UserAccount(
                id="support-admin-1",
                tenant_id="system",
                username="support-admin",
                roles=["platform-admin"],
                permissions=["manage:all_tenants"],
                status="active",
            )
        )
        session.commit()
    finally:
        session.close()

    principal = SimpleNamespace(
        principal_type="user",
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
        user_id="support-admin-1",
    )
    admin_app = Flask("contact-admin")
    admin_app.register_blueprint(
        create_public_contact_admin_blueprint(
            session_factory,
            require_auth_fn=lambda _permission: lambda route: route,
            current_user_fn=lambda: principal,
        )
    )
    with admin_app.test_client() as admin_client:
        listing = admin_client.get("/api/v1/admin/contact/enquiries")
        assert listing.status_code == 200
        assert listing.get_json()["items"][0]["reference"].startswith("PG-")

        administrators = admin_client.get("/api/v1/admin/contact/administrators")
        assert administrators.status_code == 200
        assert administrators.get_json()["items"] == [
            {"id": "support-admin-1", "username": "support-admin"},
        ]
        statistics = admin_client.get("/api/v1/admin/contact/statistics")
        assert statistics.status_code == 200
        assert statistics.get_json()["total"] == 1
        assert statistics.get_json()["unread"] == 1
        assert statistics.get_json()["contact_overdue"] == 1
        assert statistics.get_json()["sales_overdue"] == 0
        assert statistics.get_json()["support_overdue"] == 0

        assert admin_client.post(
            f"/api/v1/admin/contact/enquiries/{enquiry_id}/assign",
            json={"assigned_to": "support-admin-1"},
        ).status_code == 200
        note_response = admin_client.post(
            f"/api/v1/admin/contact/enquiries/{enquiry_id}/notes",
            json={"note": "Check the account before replying."},
        )
        assert note_response.status_code == 201
        reply_response = admin_client.post(
            f"/api/v1/admin/contact/enquiries/{enquiry_id}/reply",
            json={"message": "Thanks for your enquiry. We will follow up shortly."},
            headers={"Idempotency-Key": str(uuid.uuid4())},
        )
        assert reply_response.status_code == 201

        conversation = admin_client.get(
            f"/api/v1/admin/contact/enquiries/{enquiry_id}/messages"
        ).get_json()
        assert [message["sender_type"] for message in conversation] == [
            "customer",
            "administrator",
        ]
        assert all("Check the account" not in message["message"] for message in conversation)
        mark_read = admin_client.patch(
            f"/api/v1/admin/contact/enquiries/{enquiry_id}",
            json={"is_read": True},
        )
        assert mark_read.status_code == 200
        assert mark_read.get_json()["is_read"] is True
        details = admin_client.get(
            f"/api/v1/admin/contact/enquiries/{enquiry_id}"
        ).get_json()
        assert details["internal_notes"][0]["note"] == "Check the account before replying."
        assert len(details["notifications"]) == 3
        assert all(notification["id"] for notification in details["notifications"])
        mark_unread = admin_client.patch(
            f"/api/v1/admin/contact/enquiries/{enquiry_id}",
            json={"is_read": False},
        )
        assert mark_unread.status_code == 200
        assert mark_unread.get_json()["is_read"] is False
        assert admin_client.get(
            f"/api/v1/admin/contact/enquiries/{enquiry_id}"
        ).get_json()["enquiry"]["is_read"] is False

        session = session_factory()
        try:
            enquiry = session.query(PublicContactEnquiry).filter_by(id=enquiry_id).one()
            notification = session.query(CommunicationNotification).filter_by(
                tenant_id="pesaguard-public-contact",
                idempotency_key=f"{enquiry.idempotency_key}:team",
            ).one()
            outbox_entry = session.query(CommunicationOutboxEntry).filter_by(
                notification_id=notification.id,
            ).one()
            notification.status = "dead_letter"
            outbox_entry.status = "dead_letter"
            notification_id = notification.id
            session.commit()
        finally:
            session.close()

        failed_delivery = admin_client.get(
            "/api/v1/admin/contact/enquiries?email_status=dead_letter"
        )
        assert failed_delivery.status_code == 200
        assert [item["id"] for item in failed_delivery.get_json()["items"]] == [enquiry_id]
        retry = admin_client.post(
            f"/api/v1/admin/contact/enquiries/{enquiry_id}/retry-notification",
            json={"notification_id": notification_id},
        )
        assert retry.status_code == 202
        assert retry.get_json()["status"] == "queued"

    session = session_factory()
    try:
        assert session.query(PublicContactInternalNote).count() == 1
        reply = session.query(PublicContactMessage).filter_by(message_type="reply").one()
        assert reply.email_delivery_status == "queued"
        audited_actions = {
            entry.action
            for entry in session.query(ActionAuditEntry).all()
        }
        assert {
            "contact.enquiry_read",
            "contact.enquiry_assigned",
            "contact.internal_note_added",
            "contact.reply_queued",
            "contact.notification_retry_queued",
        } <= audited_actions
    finally:
        session.close()

    non_admin = SimpleNamespace(
        principal_type="user",
        roles=["admin"],
        permissions=["manage:all_tenants"],
        user_id="tenant-admin-1",
    )
    denied_app = Flask("contact-admin-denied")
    denied_app.register_blueprint(
        create_public_contact_admin_blueprint(
            session_factory,
            require_auth_fn=lambda _permission: lambda route: route,
            current_user_fn=lambda: non_admin,
        )
    )
    with denied_app.test_client() as denied_client:
        assert denied_client.get("/api/v1/admin/contact/enquiries").status_code == 403


def test_admin_can_filter_typed_enquiries_and_manage_sales_stage(public_contact_client):
    client, session_factory, _provider = public_contact_client
    sales = client.post(
        "/sales/enquiries",
        json=valid_sales_payload(),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    support = client.post(
        "/support/tickets",
        json=valid_support_payload(),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert sales.status_code == support.status_code == 201
    session = session_factory()
    try:
        sales_enquiry = session.query(PublicContactEnquiry).filter_by(enquiry_type="sales").one()
        support_enquiry = session.query(PublicContactEnquiry).filter_by(enquiry_type="support").one()
        sales_id = sales_enquiry.id
        support_id = support_enquiry.id
        assert sales_enquiry.sla_due_at is not None
        assert support_enquiry.sla_due_at is not None
        session.add(PublicContactEmailEvent(
            id=str(uuid.uuid4()),
            enquiry_id=sales_id,
            message_id=None,
            provider="resend",
            provider_event_id="sales-delivered-event",
            event_type="email.delivered",
            event_timestamp=datetime.now(UTC),
            event_metadata={"purpose": "public_contact_team"},
        ))
        session.add(UserAccount(
            id="sales-admin-1",
            tenant_id="system",
            username="sales-admin",
            roles=["platform-admin"],
            permissions=["manage:all_tenants"],
            status="active",
        ))
        session.commit()
    finally:
        session.close()

    principal = SimpleNamespace(
        principal_type="user",
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
        user_id="sales-admin-1",
    )
    admin_app = Flask("typed-enquiry-admin")
    admin_app.register_blueprint(
        create_public_contact_admin_blueprint(
            session_factory,
            require_auth_fn=lambda _permission: lambda route: route,
            current_user_fn=lambda: principal,
        )
    )
    with admin_app.test_client() as admin_client:
        today = datetime.now(UTC).date().isoformat()
        listing = admin_client.get(
            "/api/v1/admin/contact/enquiries"
            f"?type=sales&email_status=delivered&assigned_to=unassigned"
            f"&date_from={today}&date_to={today}&sort=reference&order=asc"
        )
        assert listing.status_code == 200
        assert [item["type"] for item in listing.get_json()["items"]] == ["sales"]
        assert listing.get_json()["sort"] == "reference"
        assert listing.get_json()["order"] == "asc"
        queued = admin_client.get(
            "/api/v1/admin/contact/enquiries?type=sales&email_status=queued"
        )
        assert queued.status_code == 200
        assert queued.get_json()["total"] == 1
        assert admin_client.get(
            "/api/v1/admin/contact/enquiries?sort=private_data"
        ).status_code == 400
        assert admin_client.get(
            "/api/v1/admin/contact/enquiries?date_from=not-a-date"
        ).status_code == 400
        assert admin_client.get(
            "/api/v1/admin/contact/enquiries?email_status=unknown"
        ).status_code == 400
        stage = admin_client.patch(
            f"/api/v1/admin/contact/enquiries/{sales_id}",
            json={"sales_stage": "qualified"},
        )
        assert stage.status_code == 200
        assert stage.get_json()["sales_stage"] == "qualified"
        assigned = admin_client.post(
            f"/api/v1/admin/contact/enquiries/{support_id}/assign",
            json={"assigned_to": "sales-admin-1"},
        )
        assert assigned.status_code == 200
        assert assigned.get_json()["status"] == "assigned"


def test_admin_sales_and_support_workflows_are_persisted_and_audited(public_contact_client):
    client, session_factory, _provider = public_contact_client
    sales_response = client.post(
        "/sales/enquiries",
        json=valid_sales_payload(),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    support_response = client.post(
        "/support/tickets",
        json=valid_support_payload(priority="normal"),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert sales_response.status_code == support_response.status_code == 201
    session = session_factory()
    try:
        sales_id = session.query(PublicContactEnquiry).filter_by(enquiry_type="sales").one().id
        support_id = session.query(PublicContactEnquiry).filter_by(enquiry_type="support").one().id
        session.add(UserAccount(
            id="workflow-admin",
            tenant_id="system",
            username="workflow-admin",
            roles=["platform-admin"],
            permissions=["manage:all_tenants"],
            status="active",
        ))
        session.commit()
    finally:
        session.close()

    principal = SimpleNamespace(
        principal_type="user",
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
        user_id="workflow-admin",
    )
    admin_app = Flask("sales-support-workflows")
    admin_app.register_blueprint(
        create_public_contact_admin_blueprint(
            session_factory,
            require_auth_fn=lambda _permission: lambda route: route,
            current_user_fn=lambda: principal,
        )
    )
    sales_url = f"/api/v1/admin/contact/enquiries/{sales_id}"
    support_url = f"/api/v1/admin/contact/enquiries/{support_id}"
    with admin_app.test_client() as admin_client:
        premature_stage = admin_client.patch(
            sales_url,
            json={"sales_stage": "demo_scheduled"},
        )
        assert premature_stage.status_code == 409
        bypass_resolution = admin_client.patch(
            support_url,
            json={"status": "resolved"},
        )
        assert bypass_resolution.status_code == 409

        demo_time = datetime.now(UTC).replace(microsecond=0) + timedelta(days=2)
        scheduled = admin_client.post(
            f"{sales_url}/schedule-demo",
            json={"scheduled_at": demo_time.isoformat()},
        )
        assert scheduled.status_code == 201
        assert scheduled.get_json()["enquiry"]["sales_stage"] == "demo_scheduled"
        duplicate_schedule = admin_client.post(
            f"{sales_url}/schedule-demo",
            json={"scheduled_at": demo_time.isoformat()},
        )
        assert duplicate_schedule.status_code == 200
        assert duplicate_schedule.get_json()["already_scheduled"] is True

        rescheduled_time = demo_time + timedelta(days=1)
        rescheduled = admin_client.post(
            f"{sales_url}/schedule-demo",
            json={"scheduled_at": rescheduled_time.isoformat()},
        )
        assert rescheduled.status_code == 201
        assert rescheduled.get_json()["notifications_queued"] == 2

        follow_up_time = rescheduled_time + timedelta(days=3)
        activity = admin_client.post(
            f"{sales_url}/sales-activities",
            json={
                "activity_type": "follow_up",
                "summary": "Check in after the demonstration.",
                "scheduled_at": follow_up_time.isoformat(),
            },
        )
        assert activity.status_code == 201
        sales_detail = admin_client.get(sales_url).get_json()
        assert len(sales_detail["activities"]) == 3
        assert sales_detail["enquiry"]["next_follow_up_at"] is not None
        assert {
            notification["purpose"]
            for notification in sales_detail["notifications"]
        } >= {
            "public_contact_demo_customer",
            "public_contact_demo_sales",
        }
        missing_loss_reason = admin_client.patch(
            sales_url,
            json={"sales_stage": "lost"},
        )
        assert missing_loss_reason.status_code == 400
        marked_lost = admin_client.patch(
            sales_url,
            json={
                "sales_stage": "lost",
                "sales_stage_reason": "The buyer selected another provider.",
            },
        )
        assert marked_lost.status_code == 200
        loss_history = admin_client.get(sales_url).get_json()["activities"]
        assert any(
            "The buyer selected another provider." in activity["summary"]
            for activity in loss_history
        )

        escalation = admin_client.post(
            f"{support_url}/escalate",
            json={"reason": "Needs review by the senior support team."},
        )
        assert escalation.status_code == 201
        assert escalation.get_json()["escalation_level"] == 1
        assert escalation.get_json()["enquiry"]["priority"] == "high"
        resolved = admin_client.post(
            f"{support_url}/resolve",
            json={"resolution_note": "Customer confirmed the issue is fixed."},
        )
        assert resolved.status_code == 200
        assert resolved.get_json()["status"] == "resolved"

        support_detail = admin_client.get(support_url).get_json()
        assert [item["activity_type"] for item in support_detail["activities"]] == [
            "support_escalated",
            "support_resolved",
        ]
        assert any(
            notification["purpose"] == "public_contact_support_escalation"
            and notification["outbox_status"] == "pending"
            for notification in support_detail["notifications"]
        )

    session = session_factory()
    try:
        sales_enquiry = session.query(PublicContactEnquiry).filter_by(id=sales_id).one()
        support_enquiry = session.query(PublicContactEnquiry).filter_by(id=support_id).one()
        assert sales_enquiry.demo_scheduled_at is not None
        assert support_enquiry.status == "resolved"
        assert session.query(CommunicationNotification).filter_by(
            idempotency_key=f"contact-support-escalation:{support_id}:1",
        ).one()
    finally:
        session.close()


def test_resend_webhook_updates_delivery_state_and_deduplicates(
    public_contact_client,
    monkeypatch,
):
    client, session_factory, _provider = public_contact_client
    monkeypatch.setenv("PESAGUARD_EMAIL_PROVIDER", "resend")
    assert post_contact(client, str(uuid.uuid4()), valid_payload()).status_code == 201

    from communications.core.interfaces import ProviderMessage
    from communications.providers.resend import ResendEmailProvider

    provider_ids = iter(("resend-contact-1", "resend-contact-2"))

    def deliver(_self, _request):
        return ProviderMessage("resend", next(provider_ids), "accepted")

    monkeypatch.setattr(ResendEmailProvider, "send", deliver)
    from communications.worker import process_outbox_once

    session = session_factory()
    try:
        process_outbox_once(session, worker_id="resend-webhook-test", publish_events=False)
        notification = session.query(CommunicationNotification).filter_by(
            provider_message_id="resend-contact-1",
        ).one()
        enquiry_id = notification.metadata_json["contact_enquiry_id"]
    finally:
        session.close()

    signing_key = b"resend-test-secret"
    monkeypatch.setenv(
        "RESEND_WEBHOOK_SECRET",
        f"whsec_{base64.b64encode(signing_key).decode('ascii')}",
    )
    payload = {
        "type": "email.delivered",
        "created_at": datetime.now(UTC).isoformat(),
        "data": {"email_id": "resend-contact-1"},
    }
    raw_body = json.dumps(payload, separators=(",", ":")).encode()
    event_id = "evt_contact_delivery"
    timestamp = str(int(time.time()))
    signed_content = f"{event_id}.{timestamp}.".encode() + raw_body
    signature = base64.b64encode(
        hmac.new(signing_key, signed_content, hashlib.sha256).digest(),
    ).decode()
    webhook_app = Flask("resend-webhook")
    webhook_app.register_blueprint(create_public_contact_webhook_blueprint(session_factory))

    with webhook_app.test_client() as webhook_client:
        headers = {
            "svix-id": event_id,
            "svix-timestamp": timestamp,
            "svix-signature": f"v1,{signature}",
        }
        response = webhook_client.post(
            "/api/v1/webhooks/resend",
            data=raw_body,
            headers=headers,
        )
        assert response.status_code == 200
        assert response.get_json()["status"] == "processed"

        duplicate = webhook_client.post(
            "/api/v1/webhooks/resend",
            data=raw_body,
            headers=headers,
        )
        assert duplicate.status_code == 200
        assert duplicate.get_json()["status"] == "duplicate"

    session = session_factory()
    try:
        assert session.query(PublicContactEmailEvent).filter_by(
            enquiry_id=enquiry_id,
            provider_event_id=event_id,
        ).count() == 1
        notification = session.query(CommunicationNotification).filter_by(
            provider_message_id="resend-contact-1",
        ).one()
        assert notification.status == "delivered"
    finally:
        session.close()


def test_admin_reply_counts_as_first_response_only_after_delivery(
    public_contact_client,
    monkeypatch,
):
    client, session_factory, _provider = public_contact_client
    assert post_contact(client, str(uuid.uuid4()), valid_payload()).status_code == 201
    session = session_factory()
    try:
        enquiry = session.query(PublicContactEnquiry).one()
        enquiry_id = enquiry.id
        session.add(UserAccount(
            id="reply-admin",
            tenant_id="system",
            username="reply-admin",
            roles=["platform-admin"],
            permissions=["manage:all_tenants"],
            status="active",
        ))
        session.commit()
    finally:
        session.close()

    principal = SimpleNamespace(
        principal_type="user",
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
        user_id="reply-admin",
    )
    admin_app = Flask("reply-delivery-admin")
    admin_app.register_blueprint(
        create_public_contact_admin_blueprint(
            session_factory,
            require_auth_fn=lambda _permission: lambda route: route,
            current_user_fn=lambda: principal,
        )
    )
    with admin_app.test_client() as admin_client:
        response = admin_client.post(
            f"/api/v1/admin/contact/enquiries/{enquiry_id}/reply",
            json={"message": "We are looking into your enquiry."},
            headers={"Idempotency-Key": str(uuid.uuid4())},
        )
        assert response.status_code == 201

    session = session_factory()
    try:
        enquiry = session.query(PublicContactEnquiry).filter_by(id=enquiry_id).one()
        assert enquiry.first_response_at is None
        notification = session.query(CommunicationNotification).filter(
            CommunicationNotification.idempotency_key.like(
                f"contact-reply:{enquiry_id}:%",
            ),
        ).one()
        notification.provider = "resend"
        notification.provider_message_id = "admin-reply-provider-id"
        session.commit()
    finally:
        session.close()

    signing_key = b"resend-test-secret"
    monkeypatch.setenv(
        "RESEND_WEBHOOK_SECRET",
        f"whsec_{base64.b64encode(signing_key).decode('ascii')}",
    )
    payload = {
        "type": "email.delivered",
        "created_at": datetime.now(UTC).isoformat(),
        "data": {"email_id": "admin-reply-provider-id"},
    }
    raw_body = json.dumps(payload, separators=(",", ":")).encode()
    event_id = "evt_admin_reply_delivery"
    timestamp = str(int(time.time()))
    signature = base64.b64encode(
        hmac.new(
            signing_key,
            f"{event_id}.{timestamp}.".encode() + raw_body,
            hashlib.sha256,
        ).digest(),
    ).decode()
    webhook_app = Flask("admin-reply-delivery-webhook")
    webhook_app.register_blueprint(create_public_contact_webhook_blueprint(session_factory))
    with webhook_app.test_client() as webhook_client:
        delivered = webhook_client.post(
            "/api/v1/webhooks/resend",
            data=raw_body,
            headers={
                "svix-id": event_id,
                "svix-timestamp": timestamp,
                "svix-signature": f"v1,{signature}",
            },
        )
        assert delivered.status_code == 200

    session = session_factory()
    try:
        enquiry = session.query(PublicContactEnquiry).filter_by(id=enquiry_id).one()
        assert enquiry.first_response_at is not None
    finally:
        session.close()


def test_contact_sla_alert_is_durable_and_idempotent(public_contact_client):
    client, session_factory, _provider = public_contact_client
    assert post_contact(client, str(uuid.uuid4()), valid_payload()).status_code == 201
    now = datetime.now(UTC)
    session = session_factory()
    try:
        enquiry = session.query(PublicContactEnquiry).one()
        enquiry.sla_due_at = now - timedelta(minutes=1)
        session.commit()
    finally:
        session.close()

    first = queue_contact_sla_breach_notifications(session_factory, now=now)
    second = queue_contact_sla_breach_notifications(session_factory, now=now)
    assert first["queued"] == 1
    assert second["already_queued"] == 1
    session = session_factory()
    try:
        notifications = session.query(CommunicationNotification).filter(
            CommunicationNotification.idempotency_key.like("contact-sla-breach:%"),
        ).all()
        assert len(notifications) == 1
        assert notifications[0].status == "queued"
        assert notifications[0].priority == "high"
        assert session.query(ActionAuditEntry).filter_by(
            action="contact.sla_breach_notification_queued",
        ).count() == 1
    finally:
        session.close()


def test_resend_webhook_rejects_invalid_signature(public_contact_client, monkeypatch):
    _client, session_factory, _provider = public_contact_client
    signing_key = b"resend-test-secret"
    monkeypatch.setenv(
        "RESEND_WEBHOOK_SECRET",
        f"whsec_{base64.b64encode(signing_key).decode('ascii')}",
    )
    webhook_app = Flask("resend-webhook-invalid")
    webhook_app.register_blueprint(create_public_contact_webhook_blueprint(session_factory))

    with webhook_app.test_client() as webhook_client:
        response = webhook_client.post(
            "/api/v1/webhooks/resend",
            json={"type": "email.delivered", "data": {"email_id": "missing"}},
            headers={
                "svix-id": "evt_invalid",
                "svix-timestamp": str(int(time.time())),
                "svix-signature": "v1,invalid",
            },
        )

    assert response.status_code == 401


@pytest.mark.parametrize(
    ("enquiry_type", "assign_admin", "expected_recipient"),
    [
        ("contact", True, "contact-admin@example.com"),
        ("contact", False, "team@example.com"),
        ("support", False, "support@example.com"),
    ],
)
def test_resend_inbound_reply_is_threaded_and_deduplicated(
    public_contact_client,
    monkeypatch,
    enquiry_type,
    assign_admin,
    expected_recipient,
):
    client, session_factory, _provider = public_contact_client
    monkeypatch.setenv("PESAGUARD_CONTACT_INBOUND_DOMAIN", "inbound.example.com")
    sender = "support-contact@example.com" if enquiry_type == "support" else "contact@example.com"
    if enquiry_type == "support":
        submitted = client.post(
            "/support/tickets",
            json=valid_support_payload(),
            headers={"Idempotency-Key": str(uuid.uuid4())},
        )
    else:
        submitted = post_contact(client, str(uuid.uuid4()), valid_payload())
    assert submitted.status_code == 201
    reference = submitted.get_json()["reference"]
    alias = f"contact+{reference.lower()}@inbound.example.com"

    session = session_factory()
    try:
        enquiry = session.query(PublicContactEnquiry).filter_by(
            reference_number=reference,
        ).one()
        if assign_admin:
            enquiry.assigned_to = "assigned-contact-admin"
            session.add(UserAccount(
                id="assigned-contact-admin",
                tenant_id="system",
                username="contact-admin",
                email="contact-admin@example.com",
                roles=["platform-admin"],
                permissions=["manage:all_tenants"],
                status="active",
            ))
        session.commit()
        acknowledgement = session.query(CommunicationNotification).filter_by(
            recipient=sender,
        ).one()
        assert acknowledgement.metadata_json["reply_to"] == alias
    finally:
        session.close()

    import public_contact_webhooks

    email_id = str(uuid.uuid4())
    received = {
        "from": f"Test Contact <{sender}>",
        "to": [alias],
        "subject": f"Re: PesaGuard enquiry {reference}",
        "text": "Could you clarify the integration requirements?",
        "message_id": "<incoming-1@example.com>",
        "headers": {"in-reply-to": "<outbound-1@pesaguard.co.ke>"},
    }
    monkeypatch.setattr(
        public_contact_webhooks,
        "_fetch_resend_received_email",
        lambda requested_id: received if requested_id == email_id else {},
    )
    signing_key = b"resend-test-secret"
    monkeypatch.setenv(
        "RESEND_WEBHOOK_SECRET",
        f"whsec_{base64.b64encode(signing_key).decode('ascii')}",
    )
    payload = {
        "type": "email.received",
        "created_at": datetime.now(UTC).isoformat(),
        "data": {"email_id": email_id, "received_for": [alias]},
    }
    raw_body = json.dumps(payload, separators=(",", ":")).encode()
    event_id = "evt_contact_inbound"
    timestamp = str(int(time.time()))
    signed_content = f"{event_id}.{timestamp}.".encode() + raw_body
    signature = base64.b64encode(
        hmac.new(signing_key, signed_content, hashlib.sha256).digest(),
    ).decode()
    webhook_app = Flask("resend-inbound-webhook")
    webhook_app.register_blueprint(create_public_contact_webhook_blueprint(session_factory))

    with webhook_app.test_client() as webhook_client:
        headers = {
            "svix-id": event_id,
            "svix-timestamp": timestamp,
            "svix-signature": f"v1,{signature}",
        }
        response = webhook_client.post(
            "/api/v1/webhooks/resend",
            data=raw_body,
            headers=headers,
        )
        assert response.status_code == 200
        assert response.get_json() == {"status": "processed", "reference": reference}
        duplicate = webhook_client.post(
            "/api/v1/webhooks/resend",
            data=raw_body,
            headers=headers,
        )
        assert duplicate.status_code == 200
        assert duplicate.get_json() == {"status": "duplicate"}

    session = session_factory()
    try:
        enquiry = session.query(PublicContactEnquiry).filter_by(
            reference_number=reference,
        ).one()
        inbound_message = session.query(PublicContactMessage).filter_by(
            email_message_id="<incoming-1@example.com>",
        ).one()
        assert inbound_message.enquiry_id == enquiry.id
        assert inbound_message.message_type == "email_reply"
        assert inbound_message.in_reply_to == "<outbound-1@pesaguard.co.ke>"
        assert inbound_message.message == "Could you clarify the integration requirements?"
        assert enquiry.is_read is False
        assert session.query(PublicContactEmailEvent).filter_by(
            provider_event_id=event_id,
            event_type="email.received",
        ).count() == 1
        inbound_notification = session.query(CommunicationNotification).filter_by(
            idempotency_key=f"contact-reply:{enquiry.id}:inbound:{email_id}:team",
        ).one()
        assert inbound_notification.recipient == expected_recipient
        assert inbound_notification.metadata_json["contact_enquiry_id"] == enquiry.id
        assert session.query(CommunicationWebhookEvent).count() == 0
    finally:
        session.close()


def test_unmatched_resend_inbound_email_is_quarantined(
    public_contact_client,
    monkeypatch,
):
    _client, session_factory, _provider = public_contact_client
    import public_contact_webhooks

    email_id = str(uuid.uuid4())
    monkeypatch.setattr(
        public_contact_webhooks,
        "_fetch_resend_received_email",
        lambda _email_id: {
            "from": "unknown@example.com",
            "to": ["support@inbound.example.com"],
            "subject": "Unknown enquiry",
            "text": "Please contact me about my account.",
        },
    )
    monkeypatch.setenv("PESAGUARD_CONTACT_INBOUND_DOMAIN", "inbound.example.com")
    signing_key = b"resend-test-secret"
    monkeypatch.setenv(
        "RESEND_WEBHOOK_SECRET",
        f"whsec_{base64.b64encode(signing_key).decode('ascii')}",
    )
    payload = {
        "type": "email.received",
        "created_at": datetime.now(UTC).isoformat(),
        "data": {
            "email_id": email_id,
            "received_for": ["support@inbound.example.com"],
        },
    }
    raw_body = json.dumps(payload, separators=(",", ":")).encode()
    event_id = "evt_contact_unmatched"
    timestamp = str(int(time.time()))
    signed_content = f"{event_id}.{timestamp}.".encode() + raw_body
    signature = base64.b64encode(
        hmac.new(signing_key, signed_content, hashlib.sha256).digest(),
    ).decode()
    webhook_app = Flask("resend-unmatched-webhook")
    webhook_app.register_blueprint(create_public_contact_webhook_blueprint(session_factory))

    with webhook_app.test_client() as webhook_client:
        response = webhook_client.post(
            "/api/v1/webhooks/resend",
            data=raw_body,
            headers={
                "svix-id": event_id,
                "svix-timestamp": timestamp,
                "svix-signature": f"v1,{signature}",
            },
        )
        assert response.status_code == 200
        assert response.get_json()["status"] == "pending_review"

    session = session_factory()
    try:
        quarantined = session.query(CommunicationWebhookEvent).filter_by(
            provider_event_id=event_id,
            event_type="email.received",
        ).one()
        assert quarantined.status == "unmatched"
        assert quarantined.payload["received_content"]["text"] == (
            "Please contact me about my account."
        )
    finally:
        session.close()


def test_contact_form_honeypot_is_rejected(public_contact_client):
    client, session_factory, _provider = public_contact_client
    response = post_contact(
        client,
        str(uuid.uuid4()),
        valid_payload(website="automated spam"),
    )

    assert response.status_code == 400
    assert response.get_json()["error"] == "invalid_submission"
    session = session_factory()
    try:
        assert session.query(PublicContactEnquiry).count() == 0
    finally:
        session.close()


def test_contact_hourly_limit_counts_only_accepted_submissions(public_contact_client):
    client, session_factory, _provider = public_contact_client

    for _ in range(8):
        response = post_contact(client, str(uuid.uuid4()), valid_payload(message="short"))
        assert response.status_code == 400

    for index in range(5):
        response = post_contact(
            client,
            str(uuid.uuid4()),
            valid_payload(work_email=f"contact{index}@example.com"),
        )
        assert response.status_code == 201

    response = post_contact(
        client,
        str(uuid.uuid4()),
        valid_payload(work_email="sixth@example.com"),
    )
    assert response.status_code == 429
    error = response.get_json()["error"]
    assert response.get_json()["success"] is False
    assert error["code"] == "CONTACT_RATE_LIMIT_EXCEEDED"
    assert error["message"] == (
        "You have reached the maximum of 5 contact submissions per hour. Please try again later."
    )
    assert error["retry_after_seconds"] == int(response.headers["Retry-After"])
    assert error["retry_after_seconds"] > 0
    session = session_factory()
    try:
        assert session.query(PublicContactEnquiry).count() == 5
    finally:
        session.close()
    session = session_factory()
    try:
        assert session.query(CommunicationOutboxEntry).count() == 10
    finally:
        session.close()

def test_contact_hourly_limit_is_also_applied_per_email(public_contact_client):
    client, _, _provider = public_contact_client
    for index in range(5):
        response = client.post(
            "/public/contact",
            json=valid_payload(),
            headers={"Idempotency-Key": str(uuid.uuid4())},
            environ_base={"REMOTE_ADDR": f"198.51.100.{index + 1}"},
        )
        assert response.status_code == 201

    response = client.post(
        "/public/contact",
        json=valid_payload(),
        headers={"Idempotency-Key": str(uuid.uuid4())},
        environ_base={"REMOTE_ADDR": "198.51.100.6"},
    )
    assert response.status_code == 429


def test_contact_message_limit_and_request_body_limit(public_contact_client):
    client, _, _provider = public_contact_client

    too_long_message = post_contact(
        client,
        str(uuid.uuid4()),
        valid_payload(message="x" * 10_001),
    )
    assert too_long_message.status_code == 400
    assert too_long_message.get_json()["fields"]["message"] == (
        "Use 10,000 characters or fewer."
    )

    oversized_body = client.post(
        "/public/contact",
        data='{"message":"' + ("x" * 33_000) + '"}',
        content_type="application/json",
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert oversized_body.status_code == 413


def test_contact_hourly_limit_expires_on_a_rolling_window(monkeypatch):
    import rate_limiter

    now = [1_000.0]
    monkeypatch.setattr(rate_limiter.time, "time", lambda: now[0])
    limiter = rate_limiter.TokenBucketRateLimiter()

    assert limiter.reserve_distinct("visitor", "contact", "first", 3600, 2) == (
        True,
        1,
        0,
        True,
    )
    assert limiter.reserve_distinct("visitor", "contact", "second", 3600, 2) == (
        True,
        2,
        0,
        True,
    )
    limited = limiter.reserve_distinct("visitor", "contact", "third", 3600, 2)
    assert limited[0] is False
    assert limited[2] == 3600

    now[0] += 3600
    assert limiter.reserve_distinct("visitor", "contact", "third", 3600, 2) == (
        True,
        1,
        0,
        True,
    )


def valid_assisted_onboarding_payload(**overrides):
    return {
        "full_name": "Amina Wanjiku",
        "work_email": "Amina.Wanjiku@Example.com",
        "phone": "+254712345678",
        "preferred_contact_method": "email",
        "job_title": "Finance manager",
        "organization_name": "Example SACCO",
        "organization_type": "SACCO",
        "registration_number": "C.12345",
        "country": "Kenya",
        "county": "Nairobi",
        "website": "https://example.com",
        "organization_size": "20 employees",
        "estimated_transaction_volume": "2,000 monthly",
        "assistance": ["new_organization_registration", "mpesa_integration"],
        "description": "We need help preparing our registration and integration.",
        "preferred_contact_time": "Weekday mornings",
        "preferred_meeting_date": "2026-12-15",
        "preferred_meeting_time": "10:30",
        "additional_notes": "Please contact our finance team.",
        "consent": True,
        "website_honeypot": "",
        **overrides,
    }


def test_assisted_request_is_idempotent_and_tracking_is_authorized(public_contact_client):
    client, session_factory, _provider = public_contact_client
    key = str(uuid.uuid4())
    response = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=valid_assisted_onboarding_payload(),
        headers={"Idempotency-Key": key},
    )
    assert response.status_code == 201
    result = response.get_json()
    assert result["status"] == "received"
    assert result["reference"].startswith("PG-ASSIST-")
    assert len(result["tracking_token"]) == 64

    duplicate = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=valid_assisted_onboarding_payload(),
        headers={"Idempotency-Key": key},
    )
    assert duplicate.status_code == 201
    assert duplicate.get_json()["reference"] == result["reference"]
    assert duplicate.get_json()["tracking_token"] == result["tracking_token"]

    unauthorized = client.post(
        "/auth/onboarding/public/assisted-requests/status",
        json={"reference": result["reference"], "tracking_token": "0" * 64},
    )
    assert unauthorized.status_code == 404

    tracked = client.post(
        "/auth/onboarding/public/assisted-requests/status",
        json={
            "reference": result["reference"],
            "tracking_token": result["tracking_token"],
        },
    )
    assert tracked.status_code == 200
    assert tracked.get_json()["status"] == "RECEIVED"
    assert tracked.get_json()["next_action"] == "PesaGuard Operations will review your request."
    assert "email" not in tracked.get_json()

    session = session_factory()
    try:
        stored = session.query(AssistedOnboardingRequest).one()
        assert stored.work_email == "amina.wanjiku@example.com"
        assert stored.tracking_token_hash != result["tracking_token"]
        assert session.query(CommunicationOutboxEntry).count() == 2
    finally:
        session.close()


def test_assisted_request_rejects_missing_consent_and_idempotency_conflict(public_contact_client):
    client, session_factory, _provider = public_contact_client
    missing_consent = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=valid_assisted_onboarding_payload(consent=False),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert missing_consent.status_code == 400
    assert missing_consent.get_json()["fields"]["consent"]

    missing_contact_method = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=valid_assisted_onboarding_payload(preferred_contact_method=""),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert missing_contact_method.status_code == 400
    assert missing_contact_method.get_json()["fields"]["preferred_contact_method"]
    invalid_meeting = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=valid_assisted_onboarding_payload(
            preferred_meeting_date="2026-13-40",
            preferred_meeting_time="25:99",
        ),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert invalid_meeting.status_code == 400
    assert invalid_meeting.get_json()["fields"]["preferred_meeting_date"]
    assert invalid_meeting.get_json()["fields"]["preferred_meeting_time"]

    key = str(uuid.uuid4())
    accepted = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=valid_assisted_onboarding_payload(),
        headers={"Idempotency-Key": key},
    )
    assert accepted.status_code == 201
    conflict = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=valid_assisted_onboarding_payload(organization_name="Different Organization"),
        headers={"Idempotency-Key": key},
    )
    assert conflict.status_code == 409
    session = session_factory()
    try:
        assert session.query(AssistedOnboardingRequest).count() == 1
    finally:
        session.close()


def test_assisted_request_additional_information_is_persisted_and_notifies_operations(public_contact_client):
    client, session_factory, _provider = public_contact_client
    created = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=valid_assisted_onboarding_payload(),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert created.status_code == 201
    request_data = created.get_json()

    updated = client.post(
        "/auth/onboarding/public/assisted-requests/additional-information",
        json={
            "reference": request_data["reference"],
            "tracking_token": request_data["tracking_token"],
            "message": "Our registration certificate is ready for review.",
        },
    )
    assert updated.status_code == 200
    assert updated.get_json()["notification_queued"] is True

    session = session_factory()
    try:
        assert session.query(CommunicationOutboxEntry).count() == 3
        stored = session.query(AssistedOnboardingRequest).one()
        assert "registration certificate is ready" not in stored.encrypted_details
    finally:
        session.close()


def test_assisted_case_conversion_is_authorized_idempotent_and_tenant_scoped(
    public_contact_client,
    monkeypatch,
):
    client, session_factory, _provider = public_contact_client

    def authenticate_as(principal):
        monkeypatch.setattr(
            AuthRBAC,
            "verify_token",
            classmethod(lambda _cls, _token: principal),
        )
        monkeypatch.setattr(
            AuthRBAC,
            "check_permission",
            classmethod(lambda _cls, user, permission: permission in user.permissions),
        )

    created = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=valid_assisted_onboarding_payload(),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert created.status_code == 201
    session = session_factory()
    try:
        request_id = session.query(AssistedOnboardingRequest).one().id
    finally:
        session.close()
    headers = {"Authorization": "Bearer assisted-test-token"}

    authenticate_as(User("viewer", "viewer", "ops-tenant", ["viewer"], []))
    denied = client.get("/auth/onboarding/admin/assisted-requests", headers=headers)
    assert denied.status_code == 403

    authenticate_as(User(
        "operations-admin",
        "operations-admin",
        "ops-tenant",
        ["platform-admin"],
        ["manage:all_tenants"],
    ))
    converted = client.post(
        f"/auth/onboarding/admin/assisted-requests/{request_id}/convert",
        json={},
        headers=headers,
    )
    assert converted.status_code == 201
    case_id = converted.get_json()["case"]["id"]
    repeated = client.post(
        f"/auth/onboarding/admin/assisted-requests/{request_id}/convert",
        json={},
        headers=headers,
    )
    assert repeated.status_code == 200
    assert repeated.get_json()["case"]["id"] == case_id

    session = session_factory()
    try:
        case = session.query(AssistedOnboardingCase).one()
        assert case.id == case_id
        assert case.tenant_id == "ops-tenant"
        assert case.organization_id is not None
    finally:
        session.close()

    foreign_case = AssistedOnboardingCase(
        id="assist_foreign_case",
        tenant_id="other-tenant",
        created_by_user_id="other-operator",
        status="open",
        encrypted_details="not-read-by-foreign-tenant",
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
    )
    session = session_factory()
    try:
        session.add(foreign_case)
        session.commit()
    finally:
        session.close()

    tenant_app = Flask("assisted-case-tenant-scope")
    tenant_app.register_blueprint(onboarding_workflow_routes.bp)
    monkeypatch.setattr(onboarding_workflow_routes, "_session_factory", lambda: session_factory)
    authenticate_as(User(
        "other-operator",
        "other-operator",
        "different-tenant",
        ["platform-admin"],
        ["manage:all_tenants"],
    ))
    with tenant_app.test_client() as tenant_client:
        inaccessible = tenant_client.patch(
            "/auth/onboarding/admin/assisted-cases/assist_foreign_case",
            json={"notes": "unauthorized edit"},
            headers=headers,
        )
    assert inaccessible.status_code == 404


def test_assisted_request_can_explicitly_link_only_a_matching_tenant_draft(
    public_contact_client,
    monkeypatch,
):
    client, session_factory, _provider = public_contact_client
    principal = User(
        "operations-admin",
        "operations-admin",
        "ops-tenant",
        ["platform-admin"],
        ["manage:all_tenants"],
    )
    monkeypatch.setattr(
        AuthRBAC,
        "verify_token",
        classmethod(lambda _cls, _token: principal),
    )
    monkeypatch.setattr(
        AuthRBAC,
        "check_permission",
        classmethod(lambda _cls, user, permission: permission in user.permissions),
    )
    created = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=valid_assisted_onboarding_payload(),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert created.status_code == 201
    session = session_factory()
    try:
        request_id = session.query(AssistedOnboardingRequest).one().id
        matching = Organization(
            id="org_existing_match",
            tenant_id="ops-tenant",
            name="Example SACCO",
            slug="example-sacco",
            owner_user_id=None,
            onboarding_method="SELF_SERVICE",
            registration_number_digest=onboarding_workflow_routes._registration_digest("C.12345"),
            status="draft",
            settings={},
            created_at=datetime.now(UTC),
            updated_at=datetime.now(UTC),
        )
        mismatch = Organization(
            id="org_identity_mismatch",
            tenant_id="ops-tenant",
            name="Example SACCO Annex",
            slug="example-sacco-annex",
            owner_user_id=None,
            onboarding_method="SELF_SERVICE",
            registration_number_digest=None,
            status="draft",
            settings={},
            created_at=datetime.now(UTC),
            updated_at=datetime.now(UTC),
        )
        foreign = Organization(
            id="org_foreign_match",
            tenant_id="other-tenant",
            name="Example SACCO",
            slug="example-sacco",
            owner_user_id=None,
            onboarding_method="SELF_SERVICE",
            registration_number_digest=None,
            status="draft",
            settings={},
            created_at=datetime.now(UTC),
            updated_at=datetime.now(UTC),
        )
        owned = Organization(
            id="org_owned_draft",
            tenant_id="ops-tenant",
            name="Example Owned SACCO",
            slug="example-owned-sacco",
            owner_user_id="existing-owner",
            onboarding_method="SELF_SERVICE",
            registration_number_digest=None,
            status="draft",
            settings={},
            created_at=datetime.now(UTC),
            updated_at=datetime.now(UTC),
        )
        has_application = Organization(
            id="org_has_application",
            tenant_id="ops-tenant",
            name="Example Application SACCO",
            slug="example-application-sacco",
            owner_user_id=None,
            onboarding_method="SELF_SERVICE",
            registration_number_digest=None,
            status="draft",
            settings={},
            created_at=datetime.now(UTC),
            updated_at=datetime.now(UTC),
        )
        session.add_all([matching, mismatch, foreign, owned, has_application])
        session.flush()
        session.add(OnboardingSubmission(
            id="submission_existing_draft",
            tenant_id="ops-tenant",
            organization_id=has_application.id,
            requested_by_user_id="existing-requester",
            application_reference="PG-APP-EXISTING",
            onboarding_method="SELF_SERVICE",
            application_status="DRAFT",
            current_step="welcome",
            organization_verification_status="NOT_STARTED",
            provisioning_status="NOT_STARTED",
            integration_status="NOT_CONFIGURED",
            review_status="pending",
            metadata_json={},
            activation_workflow_id="workflow_existing_draft",
            idempotency_key="idempotency_existing_draft",
            status="queued",
        ))
        session.commit()
        matching_id = matching.id
        mismatch_id = mismatch.id
    finally:
        session.close()
    headers = {"Authorization": "Bearer assisted-test-token"}

    matches = client.get(
        "/auth/onboarding/admin/organizations/matches?search=Example",
        headers=headers,
    )
    assert matches.status_code == 200
    match_ids = {item["id"] for item in matches.get_json()["items"]}
    assert matching_id in match_ids
    assert mismatch_id in match_ids
    assert "org_foreign_match" not in match_ids
    assert "org_owned_draft" not in match_ids
    assert "org_has_application" not in match_ids
    registration_matches = client.get(
        "/auth/onboarding/admin/organizations/matches?search=C.12345",
        headers=headers,
    )
    assert [item["id"] for item in registration_matches.get_json()["items"]] == [matching_id]

    rejected = client.post(
        f"/auth/onboarding/admin/assisted-requests/{request_id}/convert",
        json={"existing_organization_id": mismatch_id},
        headers=headers,
    )
    assert rejected.status_code == 409
    for unavailable_id in ("org_owned_draft", "org_has_application"):
        unavailable = client.post(
            f"/auth/onboarding/admin/assisted-requests/{request_id}/convert",
            json={"existing_organization_id": unavailable_id},
            headers=headers,
        )
        assert unavailable.status_code == 409
    foreign_link = client.post(
        f"/auth/onboarding/admin/assisted-requests/{request_id}/convert",
        json={"existing_organization_id": "org_foreign_match"},
        headers=headers,
    )
    assert foreign_link.status_code == 404

    converted = client.post(
        f"/auth/onboarding/admin/assisted-requests/{request_id}/convert",
        json={"existing_organization_id": matching_id},
        headers=headers,
    )
    assert converted.status_code == 201
    case = converted.get_json()["case"]
    assert case["organization_id"] == matching_id
    session = session_factory()
    try:
        assert session.query(Organization).filter_by(tenant_id="ops-tenant").count() == 4
        linked = session.query(Organization).filter_by(id=matching_id).one()
        assert linked.name == "Example SACCO"
        assert linked.onboarding_method == "ASSISTED"
        assert session.query(AssistedOnboardingCase).filter_by(
            source_request_id=request_id,
            organization_id=matching_id,
        ).count() == 1
    finally:
        session.close()
