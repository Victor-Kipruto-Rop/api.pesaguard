import base64
import hashlib
import hmac
import json
import os
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Event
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
from pesaguard_backend_pipeline.data_protection import decrypt_value
from flask import Flask
from models import (
    AssistedOnboardingCase,
    AssistedOnboardingRequest,
    AssistedOnboardingRequestEvent,
    Base,
    OnboardingSubmission,
    Organization,
    PublicContactEmailEvent,
    PublicContactEnquiry,
    PublicContactInternalNote,
    PublicContactMessage,
    PublicContactStatusHistory,
    RequestAttachment,
    RequestDocumentRequirement,
    UserAccount,
)
from public_contact import contact_reply_address, create_public_contact_blueprint
from public_contact_admin import create_public_contact_admin_blueprint
from public_contact_webhooks import create_public_contact_webhook_blueprint
from public_sales_support import create_public_sales_support_blueprint
from rate_limiter import RateLimiter
from sqlalchemy import create_engine, event
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from workflow_scheduler import queue_contact_sla_breach_notifications


@pytest.fixture()
def public_contact_client(monkeypatch, request):
    postgres_port = None
    if getattr(request, "param", None) == "local-postgres":
        configured = os.getenv("ASSISTED_REPLY_SYNTHETIC_PG_PORT")
        if not configured:
            pytest.skip("requires a disposable local PostgreSQL fixture")
        if not configured.isascii() or not configured.isdecimal() or not 1024 < int(configured) < 65536:
            pytest.fail("expected a loopback fixture port")
        postgres_port = int(configured)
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
    engine = (
        create_engine(
            f"postgresql://pgsynthetic@127.0.0.1:{postgres_port}/pesaguard_assisted_reply_isolated",
            connect_args={"connect_timeout": 5, "options": "-c statement_timeout=10000"},
        )
        if postgres_port is not None
        else create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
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
        "customer_impact": "workflow_disrupted",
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
        initial_status = session.query(PublicContactStatusHistory).filter_by(
            enquiry_id=enquiry.id,
        ).one()
        assert initial_status.from_status is None
        assert initial_status.to_status == "new"
        assert initial_status.actor_type == "customer"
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
        assert "http://localhost:5173/contact-inbox" in team_notification.metadata_json["html"]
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


def test_support_submission_keeps_customer_impact_separate_from_internal_priority(public_contact_client):
    client, session_factory, _provider = public_contact_client
    subject = "Webhook delivery delay " + ("x" * 100)
    response = client.post(
        "/support/tickets",
        json=valid_support_payload(
            priority="critical",
            customer_impact="production_blocked",
            subject=subject,
        ),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )

    assert response.status_code == 201
    assert response.get_json()["reference"].startswith("PG-SUP-")
    session = session_factory()
    try:
        enquiry = session.query(PublicContactEnquiry).one()
        assert enquiry.enquiry_type == "support"
        assert enquiry.status == "open"
        assert enquiry.priority == "normal"
        assert enquiry.subject == subject
        assert PublicContactEnquiry.__table__.c.subject.type.length == 160
        assert enquiry.details_json["issue_category"] == "API and webhooks"
        assert enquiry.details_json["customer_reported_impact"] == "production_blocked"
        assert enquiry.details_json["tenant_reference"] == "tenant-safe-ref"
        assert session.query(CommunicationOutboxEntry).count() == 2
        team_notification = session.query(CommunicationNotification).filter_by(
            idempotency_key=f"{enquiry.idempotency_key}:team",
        ).one()
        assert team_notification.priority == "high"
        acknowledgement = session.query(CommunicationNotification).filter_by(
            recipient="support-contact@example.com",
        ).one()
        assert acknowledgement.metadata_json["subject"] == (
            "Your PesaGuard support ticket has been created"
        )
    finally:
        session.close()


@pytest.mark.parametrize("include_blank", [False, True])
def test_account_access_support_accepts_unknown_organization_and_queues_ack(public_contact_client, include_blank):
    client, session_factory, _provider = public_contact_client
    body = valid_support_payload(issue_category="Login and account access", tenant_reference="", external_reference="")
    if include_blank:
        body["organization"] = " "
    else:
        body.pop("organization")
    response = post_contact(client, str(uuid.uuid4()), body, path="/support/tickets")
    assert response.status_code == 201
    reference = response.get_json()["reference"]
    with session_factory() as session:
        enquiry = session.query(PublicContactEnquiry).one()
        assert enquiry.reference_number == reference
        assert not enquiry.organization
        assert enquiry.details_json["issue_category"] == "Login and account access"
        assert "tenant_id" not in enquiry.details_json
        acknowledgement = session.query(CommunicationNotification).filter_by(
            recipient=body["work_email"],
        ).one()
        assert f"/track-request/{reference}" in str(acknowledgement.metadata_json)
        assert session.query(CommunicationOutboxEntry).count() == 2


def test_supplied_support_org_is_validated_but_sales_still_requires_it(public_contact_client):
    client, session_factory, _provider = public_contact_client
    for bad_org in ({}, "A" * 161):
        support = post_contact(client, str(uuid.uuid4()), valid_support_payload(organization=bad_org), path="/support/tickets")
        assert support.status_code == 400
        assert "organization" in support.get_json()["fields"]
    sales = post_contact(client, str(uuid.uuid4()), valid_sales_payload(organization=""), path="/sales/enquiries")
    assert sales.status_code == 400
    assert "organization" in sales.get_json()["fields"]
    with session_factory() as session:
        assert session.query(PublicContactEnquiry).count() == 0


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
        json=valid_support_payload(customer_impact="emergency"),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )

    assert invalid_sales.status_code == 400
    assert "areas_of_interest" in invalid_sales.get_json()["fields"]
    assert invalid_support.status_code == 400
    assert "customer_impact" in invalid_support.get_json()["fields"]
    session = session_factory()
    try:
        assert session.query(PublicContactEnquiry).count() == 0
        assert session.query(CommunicationOutboxEntry).count() == 0
    finally:
        session.close()


def test_security_incident_contact_routes_to_security_not_support(public_contact_client):
    client, session_factory, _provider = public_contact_client
    response = post_contact(
        client,
        str(uuid.uuid4()),
        valid_payload(subject="Security incident"),
    )
    ordinary_support = client.post(
        "/support/tickets",
        json=valid_support_payload(issue_category="Security"),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )

    assert response.status_code == 201
    assert ordinary_support.status_code == 400
    session = session_factory()
    try:
        notification = session.query(CommunicationNotification).filter_by(
            recipient="security@example.com",
        ).one()
        assert notification.metadata_json["public_enquiry_type"] == "contact"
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
        assert [item["to_status"] for item in details["status_history"]] == [
            "submitted",
            "assigned",
            "in_progress",
        ]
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


def test_admin_document_requests_and_reviews_are_customer_visible_and_idempotent(
    public_contact_client,
    monkeypatch,
):
    client, session_factory, _provider = public_contact_client
    monkeypatch.setenv("PESAGUARD_PUBLIC_SITE_URL", "http://127.0.0.1:4390")
    assert post_contact(client, str(uuid.uuid4()), valid_payload()).status_code == 201
    with session_factory() as session:
        enquiry_id = session.query(PublicContactEnquiry).one().id
        session.add(UserAccount(
            id="document-review-admin",
            tenant_id="system",
            username="document-review-admin",
            roles=["platform-admin"],
            permissions=["manage:all_tenants"],
            status="active",
        ))
        session.commit()

    principal = SimpleNamespace(
        principal_type="user",
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
        user_id="document-review-admin",
    )
    admin_app = Flask("contact-document-admin")
    admin_app.register_blueprint(create_public_contact_admin_blueprint(
        session_factory,
        require_auth_fn=lambda _permission: lambda route: route,
        current_user_fn=lambda: principal,
    ))
    with admin_app.test_client() as admin_client:
        requirement_key = str(uuid.uuid4())
        requirement_payload = {
            "title": "Certificate of incorporation",
            "description": "Upload a current certificate of incorporation.",
            "required": True,
        }
        requirement_response = admin_client.post(
            f"/api/v1/admin/contact/enquiries/{enquiry_id}/document-requirements",
            json=requirement_payload,
            headers={"Idempotency-Key": requirement_key},
        )
        assert requirement_response.status_code == 201
        requirement_id = requirement_response.get_json()["id"]
        replayed_requirement = admin_client.post(
            f"/api/v1/admin/contact/enquiries/{enquiry_id}/document-requirements",
            json=requirement_payload,
            headers={"Idempotency-Key": requirement_key},
        )
        assert replayed_requirement.status_code == 200
        assert replayed_requirement.get_json()["id"] == requirement_id

        attachment_id = str(uuid.uuid4())
        with session_factory() as session:
            session.add(RequestAttachment(
                id=attachment_id,
                request_id=enquiry_id,
                requirement_id=requirement_id,
                uploaded_by="customer",
                file_name="certificate.pdf",
                content_type="application/pdf",
                size_bytes=20,
                content_sha256="a" * 64,
                object_key=f"request-documents/{attachment_id}",
                visibility="customer",
                storage_status="stored",
                review_status="pending_review",
            ))
            session.commit()

        review_key = str(uuid.uuid4())
        review_payload = {
            "status": "replacement_required",
            "message": "The scan is unreadable. Upload a clear PDF.",
        }
        review_url = (
            f"/api/v1/admin/contact/enquiries/{enquiry_id}"
            f"/documents/{attachment_id}/review"
        )
        reviewed = admin_client.post(
            review_url,
            json=review_payload,
            headers={"Idempotency-Key": review_key},
        )
        assert reviewed.status_code == 201
        assert reviewed.get_json()["attachment"]["review_status"] == "replacement_required"
        replayed_review = admin_client.post(
            review_url,
            json=review_payload,
            headers={"Idempotency-Key": review_key},
        )
        assert replayed_review.status_code == 200
        assert replayed_review.get_json()["attachment"]["review_status"] == "replacement_required"

        documents = admin_client.get(
            f"/api/v1/admin/contact/enquiries/{enquiry_id}/documents"
        )
        assert documents.status_code == 200
        assert documents.get_json()["requirements"][0]["status"] == "replacement_required"
        assert documents.get_json()["items"][0]["id"] == attachment_id

    with session_factory() as session:
        requirement = session.query(RequestDocumentRequirement).filter_by(id=requirement_id).one()
        assert requirement.status == "replacement_required"
        customer_messages = session.query(PublicContactMessage).filter_by(
            enquiry_id=enquiry_id,
            direction="outbound",
        ).all()
        assert any(
            "Document requested: Certificate of incorporation" in item.message
            for item in customer_messages
        )
        assert any(
            "A replacement document is required." in item.message
            for item in customer_messages
        )
        queued_emails = session.query(CommunicationNotification).filter_by(
            tenant_id="pesaguard-public-contact",
        ).all()
        assert len(queued_emails) >= 3
        reference = session.get(PublicContactEnquiry, enquiry_id).reference_number
        link = f"http://127.0.0.1:4390/track-request/{reference}/documents"
        document_emails = [
            row for row in queued_emails
            if "/documents" in (row.metadata_json or {}).get("html", "")
        ]
        assert len(document_emails) == 2
        for notification in document_emails:
            assert link in notification.message
            assert f'href="{link}"' in notification.metadata_json["html"]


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
        invalid_transition = admin_client.patch(
            support_url,
            json={"status": "closed"},
        )
        assert invalid_transition.status_code == 409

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
        assert [item["to_status"] for item in support_detail["status_history"]] == [
            "received",
            "escalated",
            "resolved",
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
        link = f"http://localhost:3000/track-request/{enquiry.reference_number}/messages"
        assert link in notification.message
        assert f'href="{link}"' in notification.metadata_json["html"]
        assert notification.metadata_json["reply_to"] == contact_reply_address(enquiry.reference_number)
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
        "has_used_reconciliation_system": False,
        "reconciliation_system_details": "",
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


def test_assisted_request_is_idempotent_and_tracking_is_authorized(
    public_contact_client,
    monkeypatch,
):
    client, session_factory, _provider = public_contact_client
    monkeypatch.delenv("NEXT_PUBLIC_SITE_URL", raising=False)
    monkeypatch.delenv("PESAGUARD_PUBLIC_SITE_URL", raising=False)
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
        acknowledgement = session.query(CommunicationNotification).filter_by(
            idempotency_key=f"assisted-request:{stored.id}:requester",
        ).one()
        assert acknowledgement.recipient == "amina.wanjiku@example.com"
        assert "Request summary:" in acknowledgement.message
        assert "Organization: Example SACCO" in acknowledgement.message
        assert "Approximate monthly transaction volume: 2,000 monthly" in acknowledgement.message
        assert "Configuring M-Pesa integration" in acknowledgement.message
        assert "The PesaGuard team will review your request and contact you using your preferred contact method." in acknowledgement.message
        email_markup = acknowledgement.metadata_json["html"]
        assert "Track My Request" in email_markup
        track_url = (
            f"http://localhost:3000/assisted-onboarding/track"
            f"?reference={result['reference']}#token={result['tracking_token']}"
        )
        assert f'href="{track_url}"' in email_markup
    finally:
        session.close()


def test_assisted_request_retry_requeues_failed_confirmation_email(
    public_contact_client,
    monkeypatch,
):
    import assisted_onboarding_intake

    client, session_factory, _provider = public_contact_client
    enqueue_email = assisted_onboarding_intake._enqueue_email
    failed_first_enqueue = True

    def fail_first_enqueue(*args, **kwargs):
        nonlocal failed_first_enqueue
        if failed_first_enqueue:
            failed_first_enqueue = False
            raise ValueError("email queue unavailable")
        return enqueue_email(*args, **kwargs)

    monkeypatch.setattr(assisted_onboarding_intake, "_enqueue_email", fail_first_enqueue)
    key = str(uuid.uuid4())
    payload = valid_assisted_onboarding_payload()
    headers = {"Idempotency-Key": key}

    first_response = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=payload,
        headers=headers,
    )
    assert first_response.status_code == 201
    assert first_response.get_json()["notifications_queued"] is False
    with session_factory() as session:
        assert session.query(CommunicationOutboxEntry).count() == 0

    retry_response = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=payload,
        headers=headers,
    )
    assert retry_response.status_code == 201
    assert retry_response.get_json()["notifications_queued"] is True
    with session_factory() as session:
        assert session.query(CommunicationOutboxEntry).count() == 2


def test_access_application_requires_acknowledgements_and_persists_organization_details(
    public_contact_client,
):
    client, session_factory, _provider = public_contact_client
    missing_acknowledgements = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=valid_assisted_onboarding_payload(
            request_type="access_application",
            terms_acknowledgement=False,
            authorized_submission=False,
        ),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert missing_acknowledgements.status_code == 400
    assert "terms_acknowledgement" in missing_acknowledgements.get_json()["fields"]
    assert "authorized_submission" in missing_acknowledgements.get_json()["fields"]

    overlong_department = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=valid_assisted_onboarding_payload(
            request_type="access_application",
            department="a" * 121,
            terms_acknowledgement=True,
            authorized_submission=True,
        ),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert overlong_department.status_code == 400
    assert "department" in overlong_department.get_json()["fields"]

    accepted = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=valid_assisted_onboarding_payload(
            request_type="access_application",
            department="  Finance    operations ",
            trading_name="Example",
            operating_address="1 Finance Road, Nairobi",
            terms_acknowledgement=True,
            authorized_submission=True,
        ),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert accepted.status_code == 201
    with session_factory() as session:
        record = session.query(AssistedOnboardingRequest).one()
        details = json.loads(decrypt_value(record.encrypted_details))
        assert details["request_type"] == "access_application"
        assert details["department"] == "Finance operations"
        assert details["trading_name"] == "Example"
        assert details["operating_address"] == "1 Finance Road, Nairobi"
        assert details["terms_acknowledgement"] is True
        assert details["authorized_submission"] is True
        acknowledgement = session.query(CommunicationNotification).filter_by(
            idempotency_key=f"assisted-request:{record.id}:requester",
        ).one()
        assert "Request type: Access application" in acknowledgement.message
        assert "Trading name: Example" in acknowledgement.message
        assert "Business operating address: 1 Finance Road, Nairobi" in acknowledgement.message


def test_assisted_tracking_link_resend_does_not_disclose_request_existence(public_contact_client):
    client, session_factory, _provider = public_contact_client
    created = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=valid_assisted_onboarding_payload(),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert created.status_code == 201
    reference = created.get_json()["reference"]

    matched = client.post(
        "/auth/onboarding/public/assisted-requests/tracking-link",
        json={"reference": reference.lower(), "email": " AMINA.WANJIKU@EXAMPLE.COM "},
    )
    unmatched = client.post(
        "/auth/onboarding/public/assisted-requests/tracking-link",
        json={"reference": "PG-ASSIST-2026-0000000000", "email": "other@example.com"},
    )

    assert matched.status_code == unmatched.status_code == 202
    assert matched.get_json() == unmatched.get_json()
    with session_factory() as session:
        assert session.query(CommunicationOutboxEntry).count() == 3


def test_assisted_decisions_are_audited_and_approved_requests_can_create_cases(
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
        json=valid_assisted_onboarding_payload(
            request_type="access_application",
            trading_name="Example SACCO",
            operating_address="1 Finance Road, Nairobi",
            terms_acknowledgement=True,
            authorized_submission=True,
        ),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert created.status_code == 201
    with session_factory() as session:
        request_id = session.query(AssistedOnboardingRequest).one().id
    headers = {"Authorization": "Bearer assisted-test-token"}

    missing_reason = client.patch(
        f"/auth/onboarding/admin/assisted-requests/{request_id}",
        json={"status": "APPROVED"},
        headers={**headers, "Idempotency-Key": str(uuid.uuid4())},
    )
    assert missing_reason.status_code == 400

    reviewing = client.patch(
        f"/auth/onboarding/admin/assisted-requests/{request_id}",
        json={
            "status": "IN_PROGRESS",
            "customer_visible_update": "PesaGuard Operations is reviewing your access request.",
        },
        headers={**headers, "Idempotency-Key": str(uuid.uuid4())},
    )
    assert reviewing.status_code == 200
    approved = client.patch(
        f"/auth/onboarding/admin/assisted-requests/{request_id}",
        json={
            "status": "APPROVED",
            "customer_visible_update": "Your request is approved. Operations will contact your administrator.",
        },
        headers={**headers, "Idempotency-Key": str(uuid.uuid4())},
    )
    assert approved.status_code == 200
    assert approved.get_json()["status"] == "APPROVED"
    case = client.post(
        f"/auth/onboarding/admin/assisted-requests/{request_id}/convert",
        json={},
        headers=headers,
    )
    assert case.status_code == 201

    with session_factory() as session:
        decision = session.query(AssistedOnboardingRequestEvent).filter_by(
            request_id=request_id,
            to_status="APPROVED",
        ).one()
        assert decision.actor_user_id == "operations-admin"
        assert decision.details["decision_reason"].startswith("Your request is approved.")
        assert decision.created_at is not None
    tracked = client.post(
        "/auth/onboarding/public/assisted-requests/status",
        json={
            "reference": created.get_json()["reference"],
            "tracking_token": created.get_json()["tracking_token"],
        },
    )
    assert tracked.status_code == 200
    assert [item["to_status"] for item in tracked.get_json()["timeline"]] == [
        "RECEIVED",
        "IN_PROGRESS",
        "APPROVED",
        "CONVERTED_TO_CASE",
    ]


def test_assisted_request_reconciliation_history_is_validated_and_persisted(
    public_contact_client,
):
    client, session_factory, _provider = public_contact_client
    missing_details = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=valid_assisted_onboarding_payload(
            has_used_reconciliation_system=True,
            reconciliation_system_details="",
        ),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert missing_details.status_code == 400
    assert missing_details.get_json()["fields"]["reconciliation_system_details"]

    accepted = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=valid_assisted_onboarding_payload(
            has_used_reconciliation_system=True,
            reconciliation_system_details="We use a spreadsheet to match bank and mobile money transactions.",
        ),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert accepted.status_code == 201

    no_history = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=valid_assisted_onboarding_payload(
            has_used_reconciliation_system=False,
            reconciliation_system_details="This value should not be retained.",
        ),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert no_history.status_code == 201

    session = session_factory()
    try:
        accepted_record = session.query(AssistedOnboardingRequest).filter_by(
            reference_number=accepted.get_json()["reference"],
        ).one()
        no_history_record = session.query(AssistedOnboardingRequest).filter_by(
            reference_number=no_history.get_json()["reference"],
        ).one()
        accepted_details = json.loads(decrypt_value(accepted_record.encrypted_details))
        no_history_details = json.loads(decrypt_value(no_history_record.encrypted_details))
        assert accepted_details["has_used_reconciliation_system"] is True
        assert accepted_details["reconciliation_system_details"].startswith("We use a spreadsheet")
        assert no_history_details["has_used_reconciliation_system"] is False
        assert no_history_details["reconciliation_system_details"] == ""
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
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert updated.status_code == 200
    assert updated.get_json()["notification_queued"] is True
    assert updated.get_json()["idempotent_replay"] is False

    session = session_factory()
    try:
        assert session.query(CommunicationOutboxEntry).count() == 3
        stored = session.query(AssistedOnboardingRequest).one()
        assert "registration certificate is ready" not in stored.encrypted_details
    finally:
        session.close()


ASSISTED_UPDATE_PATH = "/auth/onboarding/public/assisted-requests/additional-information"


def _create_assisted_update_payload(client, **values):
    response = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=valid_assisted_onboarding_payload(**values),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert response.status_code == 201, response.get_json()
    receipt = response.get_json()
    return {
        "reference": receipt["reference"],
        "tracking_token": receipt["tracking_token"],
        "message": "A synthetic certificate is ready.",
    }


def test_assisted_update_replay_does_not_duplicate_and_preserves_original_receipt(public_contact_client):
    client, session_factory, _provider = public_contact_client
    payload = _create_assisted_update_payload(client)
    headers = {"Idempotency-Key": str(uuid.uuid4())}
    first = client.post(ASSISTED_UPDATE_PATH, json=payload, headers=headers)
    assert first.status_code == 200
    receipt = first.get_json()
    assert receipt["status"] == "RECEIVED"
    assert receipt["idempotent_replay"] is False

    with session_factory() as session:
        row = session.query(AssistedOnboardingRequest).one()
        row.status = "CLOSED"
        row.updated_at = datetime.now(UTC) + timedelta(minutes=1)
        session.commit()

    replay = client.post(
        ASSISTED_UPDATE_PATH,
        json={**payload, "message": "  A synthetic certificate   is ready. "},
        headers=headers,
    )
    assert replay.status_code == 200
    assert replay.get_json() == {**receipt, "idempotent_replay": True}
    conflict = client.post(ASSISTED_UPDATE_PATH, json={**payload, "message": "A different response."}, headers=headers)
    assert conflict.status_code == 409
    assert conflict.get_json()["error"] == "idempotency_key_conflict"
    fresh = client.post(ASSISTED_UPDATE_PATH, json=payload, headers={"Idempotency-Key": str(uuid.uuid4())})
    assert fresh.status_code == 409
    assert fresh.get_json()["error"] == "request_closed"
    with session_factory() as session:
        event = session.query(AssistedOnboardingRequestEvent).filter_by(event_type="customer_information_added").one()
        row = session.query(AssistedOnboardingRequest).one()
        assert json.loads(decrypt_value(row.encrypted_details))["additional_information"] == [
            {"message": payload["message"], "submitted_at": receipt["updated_at"]},
        ]
        assert session.query(CommunicationOutboxEntry).count() == 3
        assert payload["message"] not in json.dumps(event.details)
        assert payload["tracking_token"] not in json.dumps(event.details)
        assert event.details["message_fingerprint"] != hashlib.sha256(payload["message"].encode()).hexdigest()


def test_assisted_update_key_is_scoped_and_replay_still_requires_unexpired_proof(public_contact_client):
    client, session_factory, _provider = public_contact_client
    headers = {"Idempotency-Key": str(uuid.uuid4())}
    first = _create_assisted_update_payload(client)
    second = _create_assisted_update_payload(client, work_email="other@synthetic.example")
    assert client.post(ASSISTED_UPDATE_PATH, json=first, headers=headers).get_json()["idempotent_replay"] is False
    wrong_proof = client.post(
        ASSISTED_UPDATE_PATH,
        json={**first, "tracking_token": second["tracking_token"]},
        headers=headers,
    )
    assert wrong_proof.status_code == 404
    assert set(wrong_proof.get_json()) == {"error", "message"}
    assert client.post(ASSISTED_UPDATE_PATH, json=second, headers=headers).get_json()["idempotent_replay"] is False
    with session_factory() as session:
        row = session.query(AssistedOnboardingRequest).filter_by(reference_number=first["reference"]).one()
        row.tracking_expires_at = datetime.now(UTC) - timedelta(seconds=1)
        session.commit()
    expired = client.post(ASSISTED_UPDATE_PATH, json=first, headers=headers)
    assert expired.status_code == 404
    assert expired.get_json() == wrong_proof.get_json()
    with session_factory() as session:
        assert session.query(AssistedOnboardingRequestEvent).filter_by(event_type="customer_information_added").count() == 2
        assert session.query(CommunicationOutboxEntry).count() == 6


def test_assisted_update_requires_bounded_uuid_and_body(public_contact_client):
    client, session_factory, _provider = public_contact_client
    payload = _create_assisted_update_payload(client)
    for headers in ({}, {"Idempotency-Key": "not-a-uuid"}, {"Idempotency-Key": uuid.uuid4().hex}):
        invalid = client.post(ASSISTED_UPDATE_PATH, json=payload, headers=headers)
        assert invalid.status_code == 400
        assert invalid.get_json()["error"] == "invalid_idempotency_key"
    oversized = client.post(
        ASSISTED_UPDATE_PATH,
        json={**payload, "message": "X" * 32_768},
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert oversized.status_code == 413
    assert oversized.get_json()["error"] == "request_too_large"
    with session_factory() as session:
        assert session.query(CommunicationOutboxEntry).count() == 2
        assert session.query(AssistedOnboardingRequestEvent).filter_by(event_type="customer_information_added").count() == 0


def test_assisted_update_replays_notification_only_after_outbox_failure(public_contact_client, monkeypatch):
    import assisted_onboarding_intake as route_module

    client, session_factory, _provider = public_contact_client
    payload = _create_assisted_update_payload(client)
    headers = {"Idempotency-Key": str(uuid.uuid4())}
    original = route_module._enqueue_email

    def failed_after_enqueue(*args, **kwargs):
        original(*args, **kwargs)
        raise ValueError("Synthetic failure after the outbox row was written.")

    with monkeypatch.context() as patch:
        patch.setattr(route_module, "_enqueue_email", failed_after_enqueue)
        failed = client.post(ASSISTED_UPDATE_PATH, json=payload, headers=headers)
        assert failed.status_code == 200
        assert failed.get_json()["notification_queued"] is False

    with session_factory() as session:
        assert session.query(CommunicationOutboxEntry).count() == 2

    replay = client.post(ASSISTED_UPDATE_PATH, json=payload, headers=headers)
    assert replay.status_code == 200
    assert replay.get_json() == {**failed.get_json(), "idempotent_replay": True, "notification_queued": True}
    again = client.post(ASSISTED_UPDATE_PATH, json=payload, headers=headers)
    assert again.get_json() == replay.get_json()
    with session_factory() as session:
        assert session.query(CommunicationOutboxEntry).count() == 3
        assert session.query(AssistedOnboardingRequestEvent).filter_by(event_type="customer_information_added").count() == 1
        assert session.query(AssistedOnboardingRequestEvent).filter_by(event_type="customer_information_notification_repaired").count() == 1
        assert session.query(AssistedOnboardingRequestEvent).filter_by(event_type="notification_enqueue_failed").count() == 1


@pytest.mark.parametrize("public_contact_client", ["local-postgres"], indirect=True)
def test_assisted_update_serializes_concurrent_same_key_in_postgres(public_contact_client, monkeypatch):
    import assisted_onboarding_intake as route_module

    client, session_factory, _provider = public_contact_client
    payload = _create_assisted_update_payload(client)
    headers = {"Idempotency-Key": str(uuid.uuid4())}
    app = client.application
    first_holds_lock = Event()
    second_attempts_lock = Event()
    original = route_module._enqueue_email

    def pause_while_locked(*args, **kwargs):
        if kwargs.get("purpose") == "assisted_onboarding_customer_update":
            first_holds_lock.set()
            assert second_attempts_lock.wait(8), "second request failed to attempt locking"
        return original(*args, **kwargs)

    def observe_lock(_conn, _cursor, statement, _params, _context, _many):
        if first_holds_lock.is_set() and "FOR UPDATE" in statement and "assisted_onboarding_requests" in statement:
            second_attempts_lock.set()

    def post_update():
        with app.test_client() as peer:
            response = peer.post(ASSISTED_UPDATE_PATH, json=payload, headers=headers)
            return response.status_code, response.get_json()

    monkeypatch.setattr(route_module, "_enqueue_email", pause_while_locked)
    with session_factory() as session:
        engine = session.get_bind()
    event.listen(engine, "before_cursor_execute", observe_lock)
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(post_update)
            assert first_holds_lock.wait(8), "first request failed to acquire the lock"
            second = pool.submit(post_update)
            first_status, first_receipt = first.result(timeout=12)
            second_status, second_receipt = second.result(timeout=12)
    finally:
        event.remove(engine, "before_cursor_execute", observe_lock)

    assert first_status == second_status == 200
    assert first_receipt["idempotent_replay"] is False
    assert second_receipt == {**first_receipt, "idempotent_replay": True}
    with session_factory() as session:
        assert session.query(CommunicationOutboxEntry).count() == 3
        assert session.query(AssistedOnboardingRequestEvent).filter_by(event_type="customer_information_added").count() == 1
        stored = session.query(AssistedOnboardingRequest).one()
        assert json.loads(decrypt_value(stored.encrypted_details))["additional_information"] == [
            {"message": payload["message"], "submitted_at": first_receipt["updated_at"]},
        ]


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
    reviewed = client.patch(
        f"/auth/onboarding/admin/assisted-requests/{request_id}",
        json={"status": "IN_PROGRESS"},
        headers={**headers, "Idempotency-Key": str(uuid.uuid4())},
    )
    assert reviewed.status_code == 200
    assert reviewed.get_json()["notification_queued"] is True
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


def test_assisted_request_review_notifies_customer_idempotently_and_gates_conversion(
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
    request_data = created.get_json()
    with session_factory() as session:
        request_id = session.query(AssistedOnboardingRequest).one().id
    headers = {"Authorization": "Bearer assisted-test-token"}

    premature_conversion = client.post(
        f"/auth/onboarding/admin/assisted-requests/{request_id}/convert",
        json={},
        headers=headers,
    )
    assert premature_conversion.status_code == 409

    idempotency_key = str(uuid.uuid4())
    review = client.patch(
        f"/auth/onboarding/admin/assisted-requests/{request_id}",
        json={
            "status": "IN_PROGRESS",
            "customer_visible_update": "We have started the assisted onboarding process.",
        },
        headers={**headers, "Idempotency-Key": idempotency_key},
    )
    assert review.status_code == 200
    assert review.get_json()["notification_queued"] is True

    replay = client.patch(
        f"/auth/onboarding/admin/assisted-requests/{request_id}",
        json={
            "status": "IN_PROGRESS",
            "customer_visible_update": "We have started the assisted onboarding process.",
        },
        headers={**headers, "Idempotency-Key": idempotency_key},
    )
    assert replay.status_code == 200
    assert replay.get_json()["idempotent_replay"] is True

    with session_factory() as session:
        notifications = session.query(CommunicationNotification).filter_by(
            recipient="amina.wanjiku@example.com",
        ).all()
        assert len(notifications) == 2
        review_notification = next(
            item for item in notifications
            if item.idempotency_key.endswith(f":review:{uuid.UUID(idempotency_key)}")
        )
        assert "started the assisted onboarding process" in review_notification.message
        assert session.query(AssistedOnboardingRequestEvent).filter_by(
            request_id=request_id,
            idempotency_key=f"request-update:{uuid.UUID(idempotency_key)}",
        ).count() == 1

    tracked = client.post(
        "/auth/onboarding/public/assisted-requests/status",
        json={
            "reference": request_data["reference"],
            "tracking_token": request_data["tracking_token"],
        },
    )
    assert tracked.status_code == 200
    assert tracked.get_json()["status"] == "IN_PROGRESS"
    assert tracked.get_json()["customer_visible_update"] == "We have started the assisted onboarding process."

    converted = client.post(
        f"/auth/onboarding/admin/assisted-requests/{request_id}/convert",
        json={},
        headers=headers,
    )
    assert converted.status_code == 201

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
    other_operator = User(
        "other-operator",
        "other-operator",
        "different-tenant",
        ["platform-admin"],
        ["manage:all_tenants"],
    )
    monkeypatch.setattr(
        AuthRBAC,
        "verify_token",
        classmethod(lambda _cls, _token: other_operator),
    )
    monkeypatch.setattr(
        AuthRBAC,
        "check_permission",
        classmethod(lambda _cls, user, permission: permission in user.permissions),
    )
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
    reviewed = client.patch(
        f"/auth/onboarding/admin/assisted-requests/{request_id}",
        json={"status": "IN_PROGRESS"},
        headers={**headers, "Idempotency-Key": str(uuid.uuid4())},
    )
    assert reviewed.status_code == 200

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


def test_assisted_public_tracking_has_safe_handoff_without_exposing_invitation(
    public_contact_client, monkeypatch,
):
    from models import OrganizationInvitation

    client, session_factory, _provider = public_contact_client
    principal = User("ops-handoff", "ops-handoff", "ops-tenant", ["platform-admin"], ["manage:all_tenants"])
    monkeypatch.setattr(AuthRBAC, "verify_token", classmethod(lambda _cls, _token: principal))
    monkeypatch.setattr(AuthRBAC, "check_permission", classmethod(lambda _cls, user, permission: permission in user.permissions))
    monkeypatch.delenv("ASSISTED_ONBOARDING_ADMIN_URL", raising=False)
    customer = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=valid_assisted_onboarding_payload(preferred_meeting_date="", preferred_meeting_time=""),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert customer.status_code == 201, customer.get_json()
    proof = {k: customer.get_json()[k] for k in ("reference", "tracking_token")}
    with session_factory() as session:
        intake = session.query(AssistedOnboardingRequest).filter_by(reference_number=proof["reference"]).one()
        request_id = intake.id
        operations = session.query(CommunicationNotification).filter_by(
            idempotency_key=f"assisted-request:{request_id}:operations",
        ).one()
        assert f"http://localhost:4174/assisted-onboarding?request={request_id}" in operations.message
        assert proof["tracking_token"] not in operations.message

    staff = {"Authorization": "Bearer mocked-ops-session"}
    endpoint = f"/auth/onboarding/admin/assisted-requests/{request_id}"
    for state in ("IN_PROGRESS", "APPROVED"):
        changed = client.patch(endpoint, json={"status": state, "customer_visible_update": "Operations reviewed the request."},
                               headers={**staff, "Idempotency-Key": str(uuid.uuid4())})
        assert changed.status_code == 200, changed.get_json()
    conversion = client.post(endpoint + "/convert", json={}, headers=staff)
    assert conversion.status_code == 201, conversion.get_json()
    detail = client.get(endpoint, headers=staff).get_json()["request"]
    case_id = conversion.get_json()["case"]["id"]
    assert detail["case_id"] == case_id
    listing = client.get("/auth/onboarding/admin/assisted-requests?limit=1&offset=1", headers=staff).get_json()
    assert listing["total"] == 1 and not listing["items"] and listing["offset"] == 1

    def handoff():
        response = client.post("/auth/onboarding/public/assisted-requests/status", json=proof)
        assert response.status_code == 200, response.get_json()
        data = response.get_json()
        assert not {"case_id", "organization_id", "invitation_id", "email", "token", "application_reference"}.intersection(data)
        assert data["status"] == "CONVERTED_TO_CASE"
        return data["assisted_handoff"]

    assert handoff() == "WAITING_FOR_INVITATION"
    with session_factory() as session:
        case = session.get(AssistedOnboardingCase, case_id)
        invite_id = f"invite-{uuid.uuid4().hex}"
        session.add(OrganizationInvitation(
            id=invite_id, tenant_id=case.tenant_id, organization_id=case.organization_id,
            assisted_case_id=case.id, email="amina.wanjiku@example.com", role="admin", invitation_type="onboarding_admin",
            token_digest=hashlib.sha256(uuid.uuid4().bytes).hexdigest(), status="pending",
            provider_status="failed", expires_at=datetime.now(UTC) + timedelta(days=2),
            invited_by_user_id=principal.user_id,
        ))
        case.invitation_id = invite_id
        session.commit()
    assert handoff() == "DELIVERY_NEEDS_ATTENTION"
    with session_factory() as session:
        session.get(OrganizationInvitation, invite_id).provider_status = "accepted"
        session.commit()
    assert handoff() == "INVITATION_ISSUED"
    with session_factory() as session:
        invite = session.get(OrganizationInvitation, invite_id)
        invite.status = "accepted"
        invite.accepted_at = datetime.now(UTC)
        session.commit()
    assert handoff() == "CONTINUE_IN_APP"
    with session_factory() as session:
        session.get(AssistedOnboardingCase, case_id).status = "cancelled"
        session.commit()
    assert handoff() == "CASE_CLOSED"


def test_assisted_conversion_cannot_attach_a_second_request_to_claimed_draft(public_contact_client, monkeypatch):
    client, session_factory, _provider = public_contact_client
    principal = User("ops-conversion", "ops-conversion", "ops-tenant", ["platform-admin"], ["manage:all_tenants"])
    monkeypatch.setattr(AuthRBAC, "verify_token", classmethod(lambda _cls, _token: principal))
    monkeypatch.setattr(AuthRBAC, "check_permission", classmethod(lambda _cls, user, permission: permission in user.permissions))
    staff = {"Authorization": "Bearer mocked-ops-session"}
    ids = []
    for index, email in enumerate(("first-conversion@example.test", "second-conversion@example.test")):
        response = client.post(
            "/auth/onboarding/public/assisted-requests",
            json=valid_assisted_onboarding_payload(work_email=email, organization_name=f"Example SACCO Division {index}",
                                                   preferred_meeting_date="", preferred_meeting_time=""),
            headers={"Idempotency-Key": str(uuid.uuid4())},
        )
        assert response.status_code == 201, response.get_json()
        with session_factory() as session:
            ids.append(session.query(AssistedOnboardingRequest).filter_by(reference_number=response.get_json()["reference"]).one().id)
            session.get(AssistedOnboardingRequest, ids[-1]).status = "APPROVED"
            session.commit()
    endpoint = "/auth/onboarding/admin/assisted-requests"
    first = client.post(f"{endpoint}/{ids[0]}/convert", json={}, headers=staff)
    assert first.status_code == 201, first.get_json()
    occupied = first.get_json()["case"]["organization_id"]
    auto = client.post(f"{endpoint}/{ids[1]}/convert", json={}, headers=staff)
    assert auto.status_code == 409, auto.get_json()
    explicit = client.post(f"{endpoint}/{ids[1]}/convert", json={"existing_organization_id": occupied}, headers=staff)
    assert explicit.status_code == 409, explicit.get_json()
    candidates = client.get("/auth/onboarding/admin/organizations/matches?search=Example%20SACCO", headers=staff)
    assert candidates.status_code == 200 and not candidates.get_json()["items"]
    with session_factory() as session:
        assert session.query(AssistedOnboardingCase).filter_by(organization_id=occupied).count() == 1
        assert session.get(AssistedOnboardingRequest, ids[1]).status == "APPROVED"


@pytest.mark.parametrize(("env", "public", "admin", "app"), [
    ("development", "http://localhost:3000", "http://localhost:4174", "http://localhost:5173"),
    ("test", "http://localhost:3000", "http://localhost:4174", "http://localhost:5173"),
    ("staging", "https://www.staging.pesaguard.co.ke", "https://admin.staging.pesaguard.co.ke", "https://app.staging.pesaguard.co.ke"),
    ("production", "https://www.pesaguard.co.ke", "https://admin.pesaguard.co.ke", "https://app.pesaguard.co.ke"),
])
def test_public_and_staff_ctas_are_environment_bound(public_contact_client, monkeypatch, env, public, admin, app):
    client, session_factory, _provider = public_contact_client
    monkeypatch.setenv("PESAGUARD_PAYLOAD_ENCRYPTION_KEY", uuid.uuid4().hex + uuid.uuid4().hex)
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", env)
    for name in ("NEXT_PUBLIC_SITE_URL", "PESAGUARD_PUBLIC_SITE_URL", "PESAGUARD_APP_URL",
                 "PESAGUARD_EMAIL_PUBLIC_ORIGIN", "PESAGUARD_EMAIL_ADMIN_ORIGIN", "PESAGUARD_EMAIL_APP_ORIGIN"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ASSISTED_ONBOARDING_ADMIN_URL", admin + "/assisted-onboarding")
    principal = User("ops-test", "ops-test", "ops-test", ["platform-admin"], ["manage:all_tenants"])
    monkeypatch.setattr(AuthRBAC, "verify_token", classmethod(lambda _cls, _token: principal))
    monkeypatch.setattr(AuthRBAC, "check_permission", classmethod(lambda _cls, user, permission: permission in user.permissions))
    base = "/auth/onboarding"
    intake = client.post(base + "/public/assisted-requests",
                         json=valid_assisted_onboarding_payload(
                             request_type="access_application", terms_acknowledgement=True, authorized_submission=True,
                         ),
                         headers={"Idempotency-Key": str(uuid.uuid4())})
    assert intake.status_code == 201, intake.get_json()
    receipt = intake.get_json()
    proof = {key: receipt[key] for key in ("reference", "tracking_token")}
    with session_factory() as session:
        row = session.query(AssistedOnboardingRequest).one()
        request_id, email = row.id, row.work_email
    staff_path = base + f"/admin/assisted-requests/{request_id}"
    assert client.get(staff_path).status_code == 401
    result = client.patch(staff_path, json={"status": "IN_PROGRESS", "customer_visible_update": "Synthetic review started."},
                         headers={"Authorization": "Bearer local-only", "Idempotency-Key": str(uuid.uuid4())})
    assert result.status_code == 200 and result.get_json()["notification_queued"] is True
    assert client.post(base + "/public/assisted-requests/additional-information",
                       json={**proof, "message": "Synthetic additional information."},
                       headers={"Idempotency-Key": str(uuid.uuid4())}).status_code == 200
    assert client.post(base + "/public/assisted-requests/tracking-link",
                       json={"reference": proof["reference"], "email": email}).status_code == 202
    assert client.post(base + "/public/assisted-requests/status", json=proof).status_code == 200
    assert client.post(base + "/public/assisted-requests/status",
                       json={**proof, "tracking_token": "0" * 64}).status_code == 404
    contact = post_contact(client, str(uuid.uuid4()), valid_payload())
    assert contact.status_code == 201
    tracking_url = f"{public}/assisted-onboarding/track?reference={proof['reference']}#token={proof['tracking_token']}"
    operations_url = f"{admin}/assisted-onboarding?request={request_id}"
    with session_factory() as session:
        emails = {(row.metadata_json or {}).get("purpose"): row for row in session.query(CommunicationNotification)}
        for purpose in ("assisted_onboarding_request_acknowledgement",
                        "assisted_onboarding_request_status_update", "assisted_onboarding_tracking_link"):
            assert tracking_url in emails[purpose].message
            assert f'href="{tracking_url}"' in emails[purpose].metadata_json["html"]
        for purpose in ("assisted_onboarding_operations_request", "assisted_onboarding_customer_update"):
            assert operations_url in emails[purpose].message
            assert f'href="{operations_url}"' in emails[purpose].metadata_json["html"]
            assert proof["tracking_token"] not in emails[purpose].message + emails[purpose].metadata_json["html"]
        ack_url = f"{public}/track-request/{contact.get_json()['reference']}"
        assert ack_url in emails["public_contact_acknowledgement"].message
        assert f'href="{ack_url}"' in emails["public_contact_acknowledgement"].metadata_json["html"]
        assert f'href="{app}/contact-inbox"' in emails["public_contact_team"].metadata_json["html"]


def test_invalid_public_and_staff_ctas_never_leak_tracking_token_or_link_cross_environment(public_contact_client, monkeypatch):
    client, session_factory, _provider = public_contact_client
    monkeypatch.setenv("PESAGUARD_PAYLOAD_ENCRYPTION_KEY", uuid.uuid4().hex + uuid.uuid4().hex)
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "staging")
    monkeypatch.setenv("PESAGUARD_EMAIL_PUBLIC_ORIGIN", "https://www.staging.pesaguard.co.ke@invalid.example")
    monkeypatch.setenv("ASSISTED_ONBOARDING_ADMIN_URL", "https://admin.pesaguard.co.ke/assisted-onboarding")
    monkeypatch.setenv("PESAGUARD_EMAIL_APP_ORIGIN", "https://app.pesaguard.co.ke")
    base = "/auth/onboarding/public/assisted-requests"
    intake = client.post(base, json=valid_assisted_onboarding_payload(), headers={"Idempotency-Key": str(uuid.uuid4())})
    assert intake.status_code == 201
    details = intake.get_json()
    assert post_contact(client, str(uuid.uuid4()), valid_payload()).status_code == 201
    request = {"reference": details["reference"], "email": "amina.wanjiku@example.com"}
    matching = client.post(base + "/tracking-link", json=request)
    missing = client.post(base + "/tracking-link", json={**request, "email": "nonmatching@example.test"})
    assert matching.status_code == missing.status_code == 202
    assert matching.get_json() == missing.get_json()
    with session_factory() as session:
        emails = {(row.metadata_json or {}).get("purpose"): row for row in session.query(CommunicationNotification)}
        assert "assisted_onboarding_tracking_link" not in emails
        for purpose in ("assisted_onboarding_request_acknowledgement", "assisted_onboarding_operations_request",
                        "public_contact_acknowledgement", "public_contact_team"):
            email = emails[purpose]
            combined = email.message + email.metadata_json["html"]
            assert "href=" not in combined
            assert all(val not in combined for val in (details["tracking_token"], "https://admin.pesaguard.co.ke", "invalid.example"))


def valid_security_report_payload(**overrides):
    return valid_payload(**{
        "report_category": "Suspected vulnerability",
        "subject": "Synthetic report summary",
        "message": "Synthetic confidential report body for the secure inbox.",
        "privacy_consent": True,
        **overrides,
    })


def test_web_security_report_has_private_content_and_a_reference(public_contact_client):
    client, session_factory, _provider = public_contact_client
    key = str(uuid.uuid4())
    payload = valid_security_report_payload(utm_source="should-not-be-recorded-or-emailed")
    received = post_contact(client, key, payload, path="/security/reports")
    assert received.status_code == 201
    reference = received.get_json()["reference"]
    assert post_contact(client, key, payload, path="/security/reports").get_json()["reference"] == reference
    assert post_contact(
        client, key, {**payload, "subject": "A different summary"}, path="/security/reports",
    ).status_code == 409

    with session_factory() as session:
        enquiry = session.query(PublicContactEnquiry).one()
        assert enquiry.reference_number == reference
        assert enquiry.source == "security_report"
        assert enquiry.subject == "Security and compliance"
        assert enquiry.details_json == {
            "request_category": payload["report_category"],
            "report_summary": payload["subject"],
        }
        assert enquiry.message == payload["message"]
        team = session.query(CommunicationNotification).filter_by(recipient="security@example.com").one()
        customer = session.query(CommunicationNotification).filter_by(recipient=payload["work_email"]).one()
        assert session.query(CommunicationNotification).count() == 2
        for notice in (team, customer):
            mail = str(notice.metadata_json) + notice.message
            assert reference in mail
            assert payload["subject"] not in mail
            assert payload["message"] not in mail
            assert payload["utm_source"] not in mail
        assert "http://localhost:5173/contact-inbox" in str(team.metadata_json)
        assert f"http://localhost:3000/track-request/{reference}" in str(customer.metadata_json)


def test_web_security_report_requires_valid_category_and_consent(public_contact_client):
    client, session_factory, _provider = public_contact_client
    response = post_contact(
        client, str(uuid.uuid4()),
        valid_security_report_payload(report_category="Billing", subject="A", privacy_consent=False),
        path="/security/reports",
    )
    assert response.status_code == 400
    assert set(response.get_json()["fields"]) == {"report_category", "subject", "privacy_consent"}
    with session_factory() as session:
        assert session.query(PublicContactEnquiry).count() == 0


def test_web_security_report_fails_closed_without_a_security_recipient(public_contact_client, monkeypatch):
    client, session_factory, _provider = public_contact_client
    monkeypatch.delenv("PESAGUARD_SECURITY_RECIPIENT")
    response = post_contact(client, str(uuid.uuid4()), valid_security_report_payload(), path="/security/reports")
    assert response.status_code == 503
    with session_factory() as session:
        assert session.query(PublicContactEnquiry).count() == 0
        assert session.query(CommunicationNotification).count() == 0


@pytest.mark.parametrize("path,payload_factory", [
    ("/support/tickets", valid_support_payload),
    ("/sales/enquiries", valid_sales_payload),
    ("/sales/demo-requests", valid_sales_payload),
])
def test_typed_contact_intake_returns_503_without_leaking_limiter_failure(
    public_contact_client, monkeypatch, path, payload_factory,
):
    client, session_factory, _provider = public_contact_client

    def unavailable(*args, **kwargs):
        raise RuntimeError("Fixture infrastructure details")

    monkeypatch.setattr("public_sales_support._reserve_hourly_submission", unavailable)
    response = post_contact(client, str(uuid.uuid4()), payload_factory(), path=path)
    assert response.status_code == 503
    assert response.get_json()["error"] == "rate_limiter_unavailable"
    assert "Fixture infrastructure details" not in response.get_data(as_text=True)
    with session_factory() as session:
        assert session.query(PublicContactEnquiry).count() == 0
        assert session.query(CommunicationNotification).count() == 0
