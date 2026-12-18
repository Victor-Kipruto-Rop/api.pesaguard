import base64
import hashlib
import hmac
import io
import json
import time
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import onboarding_workflow_routes
import assisted_onboarding_intake as assisted_intake
import pytest
from action_audit import ActionAuditEntry
from assisted_onboarding_intake import (
    _operations_request_url,
    create_assisted_onboarding_blueprint,
)
from auth_rbac import AuthRBAC, User
from communications.models import (
    CommunicationNotification,
    CommunicationOutboxEntry,
    CommunicationWebhookEvent,
)
from communications.providers.resend import ResendEmailProvider
from pesaguard_backend_pipeline.data_protection import decrypt_document_bytes, decrypt_value
from pesaguard.modules.support.attachment_scanning import (
    AttachmentMalwareDetected,
    AttachmentScannerUnavailable,
)
from flask import Flask
from models import (
    AssistedOnboardingCase,
    AssistedOnboardingContactActivity,
    AssistedOnboardingSession,
    AssistedOnboardingRequest,
    AssistedOnboardingRequestEvent,
    Base,
    OnboardingSubmission,
    OnboardingInAppNotification,
    Organization,
    OrganizationInvitation,
    OrganizationMembership,
    PublicContactEmailEvent,
    PublicContactEnquiry,
    PublicContactInternalNote,
    PublicContactMessage,
    PublicContactStatusHistory,
    RequestAttachment,
    RequestDocumentRequirement,
    UserAccount,
)
from public_contact import create_public_contact_blueprint
from public_contact import contact_admin_url
from public_contact_admin import (
    _customer_tracking_link,
    create_public_contact_admin_blueprint,
)
from public_contact_webhooks import create_public_contact_webhook_blueprint
from public_sales_support import create_public_sales_support_blueprint
from rate_limiter import RateLimiter
from sqlalchemy import create_engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from workflow_scheduler import queue_contact_sla_breach_notifications


@pytest.fixture(autouse=True)
def platform_admin_sessions_are_mfa_verified(monkeypatch):
    monkeypatch.setattr(
        AuthRBAC,
        "has_verified_mfa_session",
        classmethod(lambda _cls, _user: True),
    )


@pytest.mark.parametrize("status", ["APPROVED", "REJECTED"])
def test_access_application_decision_email_names_next_step_and_safe_cta(monkeypatch, status):
    monkeypatch.setattr(assisted_intake, "_tracking_secret", lambda: "test-secret")
    monkeypatch.setattr(assisted_intake, "_tracking_token", lambda *_: "test-tracking-token")
    application = SimpleNamespace(
        id="synthetic-request",
        idempotency_key="synthetic-idempotency",
        reference_number="PG-ASSIST-2026-ABCDEF1234",
        request_type="access_application",
        status=status,
        customer_visible_update="Review note <script>hidden</script>",
        full_name="Synthetic Applicant",
        work_email="applicant@example.invalid",
    )

    message = assisted_intake._customer_status_email_payload(application, update_id="decision-1")

    assert message["recipient"] == "applicant@example.invalid"
    assert "access application" in message["subject"]
    assert "View application status:" in message["text"]
    assert "/assisted-onboarding/track?reference=PG-ASSIST-2026-ABCDEF1234" in message["text"]
    assert "<script>" not in message["markup"]
    assert "Review note &lt;script&gt;hidden&lt;/script&gt;" in message["markup"]
    if status == "APPROVED":
        assert "separate, secure invitation" in message["text"]
        assert "only after account setup and workspace activation" in message["text"]
    else:
        assert "was not approved" in message["text"]
        assert "contact support and quote your reference" in message["text"]
        assert f"Contact support: {assisted_intake.public_url('/contact')}" in message["text"]
        assert '>Contact support</a>' in message["markup"]


def test_legacy_public_contact_import_is_canonical_module_alias():
    import public_contact as legacy
    from pesaguard.modules.support import public_contact as canonical

    assert legacy is canonical


def test_customer_document_tracking_links_follow_public_site_environment(monkeypatch):
    monkeypatch.delenv("PESAGUARD_PUBLIC_SITE_URL", raising=False)
    monkeypatch.delenv("NEXT_PUBLIC_SITE_URL", raising=False)
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    assert _customer_tracking_link("PG-2026-ABC123DEF456", "documents") == (
        "http://127.0.0.1:3000/track-request/PG-2026-ABC123DEF456/documents"
    )

    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    assert _customer_tracking_link("PG-2026-ABC123DEF456", "documents") == (
        "https://www.pesaguard.co.ke/track-request/PG-2026-ABC123DEF456/documents"
    )


def test_contact_inbox_links_follow_admin_url_environment(monkeypatch):
    monkeypatch.delenv("PESAGUARD_ADMIN_APP_URL", raising=False)
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    assert contact_admin_url() == "http://127.0.0.1:5174/contact-inbox"

    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    assert contact_admin_url() == "https://admin.pesaguard.co.ke/contact-inbox"


def test_operations_request_link_requires_a_configured_safe_origin(monkeypatch):
    reference = "PG-ASSIST-2026-ABCDEF1234"
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    monkeypatch.delenv("PESAGUARD_ADMIN_APP_URL", raising=False)
    assert _operations_request_url(reference) == (
        "https://admin.pesaguard.co.ke/onboarding/access-requests"
        f"?reference={reference}"
    )

    monkeypatch.setenv("PESAGUARD_ADMIN_APP_URL", "http://operations.example.test")
    assert _operations_request_url(reference) is None

    monkeypatch.setenv("PESAGUARD_ADMIN_APP_URL", "https://operations.example.test/ops/")
    assert _operations_request_url(reference) is None

    monkeypatch.setenv("PESAGUARD_ADMIN_APP_URL", "https://operations.example.test")
    assert _operations_request_url(reference) == (
        "https://operations.example.test/onboarding/access-requests"
        f"?reference={reference}"
    )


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
        "privacy_consent": True,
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
        "privacy_consent": True,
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
        "privacy_consent": True,
        "external_reference": "request-123",
        "website": "",
        **overrides,
    }


def valid_security_payload(**overrides):
    return {
        "full_name": "Security Reporter",
        "work_email": "reporter@example.com",
        "organization": "",
        "report_category": "Suspected vulnerability",
        "subject": "Unexpected public data response",
        "message": "A public endpoint returned information outside the expected response.",
        "privacy_consent": True,
        "website": "",
        **overrides,
    }


def post_contact(client, key, payload, path="/public/contact"):
    return client.post(
        path,
        json=payload,
        headers={"Idempotency-Key": key},
    )


@pytest.mark.parametrize(
    ("path", "flow", "source"),
    [
        ("/contact", "contact", None),
        ("/sales/enquiries", "sales", "website"),
        ("/sales/demo-requests", "sales", "request_demo"),
        ("/support/tickets", "support", "website"),
        ("/security/reports", "security", "responsible_disclosure"),
    ],
)
def test_required_public_form_fields_are_committed_before_receipt(
    public_contact_client, path, flow, source,
):
    client, session_factory, _provider = public_contact_client
    common = {
        "full_name": "Example Person",
        "work_email": "Person@example.com",
        "privacy_consent": True,
        "website": "",
    }
    subject = "General enquiry" if flow == "contact" else "Example request"
    body = "Please review these synthetic details."
    details = {}
    values = {"subject": subject, "message": body}
    if flow == "contact":
        values["category"] = "General Inquiry"
        details["contact_category"] = values["category"]
    elif flow == "sales":
        values = {
            "organization": "Example Ltd",
            "organization_type": "Fintech",
            "areas_of_interest": ["Transaction reconciliation", "API integration"],
        }
        details = {k: values[k] for k in ("organization_type", "areas_of_interest")}
        subject = "Sales enquiry"
        body = "Areas of interest: Transaction reconciliation, API integration"
        if source == "website":
            values["estimated_transaction_volume"] = "1,001–10,000 per month"
            values["additional_information"] = (
                "Enquiry type: Pricing consultation\nPackage of interest: Growth"
            )
            details["estimated_transaction_volume"] = values["estimated_transaction_volume"]
            body += "\n\nAdditional information: " + values["additional_information"]
    elif flow == "support":
        values.update(
            organization="Example Ltd",
            issue_category="API and webhooks",
            customer_impact="workflow_disrupted",
        )
        details = {
            "issue_category": values["issue_category"],
            "customer_reported_impact": values["customer_impact"],
        }
    else:
        values["report_category"] = "Other security concern"
        details["report_category"] = values["report_category"]

    key = str(uuid.uuid4())
    payload = {**common, **values}
    response = post_contact(client, key, payload, path=path)
    assert response.status_code == 201
    reference = response.get_json()["reference"]
    assert response.get_json()["status"] == "received"
    retry = post_contact(client, key, payload, path=path)
    assert retry.status_code == 201
    assert retry.get_json()["reference"] == reference

    with session_factory() as session:
        enquiry = session.query(PublicContactEnquiry).one()
        assert enquiry.reference_number == reference
        assert enquiry.enquiry_type == flow
        if source is not None:
            assert enquiry.source == source
        assert enquiry.full_name == common["full_name"]
        assert enquiry.work_email == common["work_email"].lower()
        assert enquiry.organization == values.get("organization")
        assert enquiry.subject == subject
        assert enquiry.message == body
        assert enquiry.privacy_consent is True
        assert enquiry.privacy_consent_at is not None
        assert enquiry.privacy_consent_version == "public-contact-v1"
        assert {k: enquiry.details_json[k] for k in details} == details
        assert "website" not in (enquiry.details_json or {})
        initial = session.query(PublicContactMessage).filter_by(
            enquiry_id=enquiry.id, message_type="initial",
        ).one()
        assert initial.message == body
        assert session.query(CommunicationOutboxEntry).count() == 2


def test_contact_is_available_at_canonical_and_legacy_paths(public_contact_client):
    client, _, _provider = public_contact_client
    key = str(uuid.uuid4())
    canonical = post_contact(client, key, valid_payload(), path="/contact")
    legacy = post_contact(client, key, valid_payload())

    assert canonical.status_code == 201
    assert legacy.status_code == 201
    assert legacy.get_json()["reference"] == canonical.get_json()["reference"]


def test_contact_submission_is_persisted_and_idempotent(public_contact_client, monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    monkeypatch.delenv("PESAGUARD_ADMIN_APP_URL", raising=False)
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
        assert enquiry.privacy_consent is True
        assert enquiry.privacy_consent_at is not None
        assert enquiry.privacy_consent_version == "public-contact-v1"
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
        assert "http://127.0.0.1:5174/contact-inbox" in team_notification.metadata_json["html"]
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


@pytest.mark.parametrize(
    ("subject", "expected_team_recipient"),
    [
        ("Partnership", "sales@example.com"),
        ("Technical question", "support@example.com"),
        ("M-Pesa integration", "support@example.com"),
    ],
)
def test_contact_routes_partnership_and_technical_topics_to_the_right_team(
    public_contact_client,
    subject,
    expected_team_recipient,
):
    client, session_factory, _provider = public_contact_client
    response = post_contact(client, str(uuid.uuid4()), valid_payload(subject=subject))

    assert response.status_code == 201
    session = session_factory()
    try:
        notifications = session.query(CommunicationNotification).all()
        team_notification = next(
            item
            for item in notifications
            if item.metadata_json["purpose"] == "public_contact_team"
        )
        acknowledgement = next(
            item
            for item in notifications
            if item.metadata_json["purpose"] == "public_contact_acknowledgement"
        )
        assert team_notification.recipient == expected_team_recipient
        assert acknowledgement.recipient == "contact@example.com"
    finally:
        session.close()


@pytest.mark.parametrize(
    ("subject", "missing_variables"),
    [
        ("Partnership", ("SALES_NOTIFICATION_EMAIL", "PESAGUARD_SALES_RECIPIENT")),
        ("Technical question", ("SUPPORT_NOTIFICATION_EMAIL", "PESAGUARD_SUPPORT_RECIPIENT")),
    ],
)
def test_contact_specialized_routing_fails_closed_without_team_recipient(
    public_contact_client,
    monkeypatch,
    subject,
    missing_variables,
):
    client, session_factory, _provider = public_contact_client
    for variable in missing_variables:
        monkeypatch.delenv(variable, raising=False)

    response = post_contact(client, str(uuid.uuid4()), valid_payload(subject=subject))

    assert response.status_code == 503
    session = session_factory()
    try:
        assert session.query(PublicContactEnquiry).count() == 0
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
        assert enquiry.privacy_consent is True
        assert enquiry.privacy_consent_at is not None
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


def test_security_report_persists_consent_and_queues_restricted_notifications(
    public_contact_client,
):
    client, session_factory, _provider = public_contact_client
    key = str(uuid.uuid4())
    response = client.post(
        "/security/reports",
        json=valid_security_payload(),
        headers={"Idempotency-Key": key},
    )

    assert response.status_code == 201
    assert response.get_json()["reference"].startswith("PG-SEC-")
    session = session_factory()
    try:
        enquiry = session.query(PublicContactEnquiry).one()
        assert enquiry.enquiry_type == "security"
        assert enquiry.source == "responsible_disclosure"
        assert enquiry.status == "open"
        assert enquiry.priority == "high"
        assert enquiry.details_json == {"report_category": "Suspected vulnerability"}
        assert enquiry.privacy_consent is True
        assert enquiry.privacy_consent_at is not None
        assert enquiry.privacy_consent_version == "public-contact-v1"
        assert session.query(PublicContactMessage).filter_by(
            enquiry_id=enquiry.id,
            message_type="initial",
        ).count() == 1
        assert session.query(CommunicationOutboxEntry).count() == 2
        team_notification = session.query(CommunicationNotification).filter_by(
            recipient="security@example.com",
        ).one()
        assert team_notification.metadata_json["public_enquiry_type"] == "security"
        assert "PesaGuard security report" in team_notification.metadata_json["subject"]
        assert session.query(CommunicationNotification).filter_by(
            recipient="reporter@example.com",
        ).count() == 1
        enquiry_id = enquiry.id
        reference = enquiry.reference_number
    finally:
        session.close()

    replay = client.post(
        "/security/reports",
        json=valid_security_payload(),
        headers={"Idempotency-Key": key},
    )
    assert replay.status_code == 201
    assert replay.get_json()["reference"] == reference
    conflict = client.post(
        "/security/reports",
        json=valid_security_payload(subject="A different issue"),
        headers={"Idempotency-Key": key},
    )
    assert conflict.status_code == 409

    principal = SimpleNamespace(
        principal_type="user",
        roles=["super-admin"],
        permissions=["manage:all_tenants"],
        user_id="security-admin",
    )
    admin_app = Flask("security-contact-admin")
    admin_app.register_blueprint(create_public_contact_admin_blueprint(
        session_factory,
        require_auth_fn=lambda _permission: lambda route: route,
        current_user_fn=lambda: principal,
    ))
    with admin_app.test_client() as admin_client:
        listing = admin_client.get(
            "/api/v1/admin/contact/enquiries?type=security",
        )
        assert listing.status_code == 200
        item = listing.get_json()["items"][0]
        assert item["id"] == enquiry_id
        assert item["type"] == "security"
        assert item["privacy_consent"] is True
        assert item["privacy_consent_version"] == "public-contact-v1"
        updated = admin_client.patch(
            f"/api/v1/admin/contact/enquiries/{enquiry_id}",
            json={"is_read": True, "status": "in_progress"},
        )
        assert updated.status_code == 200
        assert updated.get_json()["is_read"] is True
        escalated = admin_client.post(
            f"/api/v1/admin/contact/enquiries/{enquiry_id}/escalate",
            json={"reason": "Security review is required."},
        )
        assert escalated.status_code == 201
        assert escalated.get_json()["enquiry"]["status"] == "escalated"
        resolved = admin_client.post(
            f"/api/v1/admin/contact/enquiries/{enquiry_id}/resolve",
            json={"resolution_note": "Reviewed and contained."},
        )
        assert resolved.status_code == 200
        assert resolved.get_json()["status"] == "resolved"


def test_security_reports_are_limited_to_five_per_hour(public_contact_client):
    client, session_factory, _provider = public_contact_client
    responses = [
        client.post(
            "/security/reports",
            json=valid_security_payload(),
            headers={"Idempotency-Key": str(uuid.uuid4())},
        )
        for _ in range(6)
    ]

    assert [response.status_code for response in responses] == [
        201,
        201,
        201,
        201,
        201,
        429,
    ]
    assert int(responses[-1].headers["Retry-After"]) > 0
    with session_factory() as session:
        assert session.query(PublicContactEnquiry).count() == 5


@pytest.mark.parametrize(
    ("path", "payload"),
    [
        ("/contact", valid_payload(privacy_consent=False)),
        ("/sales/enquiries", valid_sales_payload(privacy_consent=False)),
        ("/support/tickets", valid_support_payload(privacy_consent=False)),
        ("/security/reports", valid_security_payload(privacy_consent=False)),
    ],
)
def test_public_enquiries_require_explicit_privacy_consent(
    public_contact_client,
    path,
    payload,
):
    client, session_factory, _provider = public_contact_client
    response = client.post(
        path,
        json=payload,
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )

    assert response.status_code == 400
    assert "privacy_consent" in response.get_json()["fields"]
    with session_factory() as session:
        assert session.query(PublicContactEnquiry).count() == 0
        assert session.query(CommunicationOutboxEntry).count() == 0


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


def test_assigning_verified_support_admin_queues_catalog_notice_once(
    public_contact_client,
    monkeypatch,
):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    monkeypatch.delenv("PESAGUARD_ADMIN_APP_URL", raising=False)
    client, session_factory, _provider = public_contact_client
    response = client.post(
        "/support/tickets",
        json=valid_support_payload(),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert response.status_code == 201

    session = session_factory()
    try:
        enquiry = session.query(PublicContactEnquiry).one()
        enquiry_id = enquiry.id
        session.add(UserAccount(
            id="verified-support-admin",
            tenant_id="system",
            username="Support agent",
            email="SUPPORT.AGENT@EXAMPLE.COM",
            roles=["platform-admin"],
            permissions=["manage:all_tenants"],
            attributes={"email_verified": True},
            status="active",
        ))
        session.commit()
    finally:
        session.close()

    principal = SimpleNamespace(
        principal_type="user",
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
        user_id="verified-support-admin",
    )
    admin_app = Flask("support-assignment-admin")
    admin_app.register_blueprint(
        create_public_contact_admin_blueprint(
            session_factory,
            require_auth_fn=lambda _permission: lambda route: route,
            current_user_fn=lambda: principal,
        )
    )
    with admin_app.test_client() as admin_client:
        assigned = admin_client.post(
            f"/api/v1/admin/contact/enquiries/{enquiry_id}/assign",
            json={"assigned_to": "verified-support-admin"},
        )
        assert assigned.status_code == 200
        replay = admin_client.post(
            f"/api/v1/admin/contact/enquiries/{enquiry_id}/assign",
            json={"assigned_to": "verified-support-admin"},
        )
        assert replay.status_code == 200

    session = session_factory()
    try:
        notices = session.query(CommunicationNotification).filter_by(
            template_id="email.catalog.support_request_assigned",
        ).all()
        assert len(notices) == 1
        notice = notices[0]
        assert notice.tenant_id == "system"
        assert notice.recipient == "support.agent@example.com"
        assert "Test Support" in notice.message
        assert "Support agent" in notice.message
        assert "Webhook delivery delay" in notice.message
        assert "support-contact@example.com" not in notice.message
        assert "webhook attempts are delayed" not in notice.message.lower()
        assert "http://127.0.0.1:5174/contact-inbox" in notice.message
        assert session.query(CommunicationOutboxEntry).filter_by(
            notification_id=notice.id,
        ).count() == 1
    finally:
        session.close()


def test_assignment_to_unverified_support_admin_does_not_queue_catalog_notice(public_contact_client):
    client, session_factory, _provider = public_contact_client
    response = client.post(
        "/support/tickets",
        json=valid_support_payload(),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert response.status_code == 201

    session = session_factory()
    try:
        enquiry_id = session.query(PublicContactEnquiry).one().id
        session.add(UserAccount(
            id="unverified-support-admin",
            tenant_id="system",
            username="Unverified agent",
            email="unverified.agent@example.com",
            roles=["platform-admin"],
            permissions=["manage:all_tenants"],
            attributes={"email_verified": False},
            status="active",
        ))
        session.commit()
    finally:
        session.close()

    principal = SimpleNamespace(
        principal_type="user",
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
        user_id="unverified-support-admin",
    )
    admin_app = Flask("unverified-support-assignment-admin")
    admin_app.register_blueprint(
        create_public_contact_admin_blueprint(
            session_factory,
            require_auth_fn=lambda _permission: lambda route: route,
            current_user_fn=lambda: principal,
        )
    )
    with admin_app.test_client() as admin_client:
        assigned = admin_client.post(
            f"/api/v1/admin/contact/enquiries/{enquiry_id}/assign",
            json={"assigned_to": "unverified-support-admin"},
        )
        assert assigned.status_code == 200

    session = session_factory()
    try:
        assert session.query(CommunicationNotification).filter_by(
            template_id="email.catalog.support_request_assigned",
        ).count() == 0
    finally:
        session.close()


def test_admin_document_requests_and_reviews_are_customer_visible_and_idempotent(
    public_contact_client,
    monkeypatch,
):
    client, session_factory, _provider = public_contact_client
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    monkeypatch.setenv("PESAGUARD_AUDIT_SIGNING_KEY", base64.b64encode(bytes(32)).decode())
    monkeypatch.delenv("PESAGUARD_PUBLIC_SITE_URL", raising=False)
    monkeypatch.delenv("NEXT_PUBLIC_SITE_URL", raising=False)
    assert post_contact(client, str(uuid.uuid4()), valid_payload()).status_code == 201
    with session_factory() as session:
        enquiry = session.query(PublicContactEnquiry).one()
        enquiry_id = enquiry.id
        reference_number = enquiry.reference_number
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
        details = admin_client.get(
            f"/api/v1/admin/contact/enquiries/{enquiry_id}"
        )
        assert details.status_code == 200
        notification_purposes = {
            notification["purpose"]
            for notification in details.get_json()["notifications"]
        }
        assert "public_request_document_requested" in notification_purposes
        assert "public_request_document_review" in notification_purposes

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
        ).count()
        assert queued_emails >= 3
        document_emails = {
            notification.metadata_json["purpose"]: notification.metadata_json["html"]
            for notification in session.query(CommunicationNotification).filter_by(
                tenant_id="pesaguard-public-contact",
            )
            if notification.metadata_json.get("purpose") in {
                "public_request_document_requested",
                "public_request_document_review",
            }
        }
        expected_link = (
            f"https://www.pesaguard.co.ke/track-request/{reference_number}/documents"
        )
        assert f'href="{expected_link}"' in document_emails[
            "public_request_document_requested"
        ]
        assert f'href="{expected_link}"' in document_emails[
            "public_request_document_review"
        ]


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
        assert activity.status_code == 201, (activity.status_code, activity.get_json(), activity.data)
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
        "RESEND_CONTACT_WEBHOOK_SECRET",
        f"whsec_{base64.b64encode(signing_key).decode('ascii')}",
    )
    monkeypatch.setenv(
        "RESEND_WEBHOOK_SECRET",
        f"whsec_{base64.b64encode(b'communications-webhook-secret').decode('ascii')}",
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


def membership_access_payload(**overrides):
    payload = valid_assisted_onboarding_payload(
        request_type="membership_access",
        work_email="Amina.Wanjiku@Example.com",
        organization_name="Existing SACCO",
        registration_number="REG-12345",
        organization_type="",
        country="",
        county="",
        website="",
        organization_size="",
        estimated_transaction_volume="",
        assistance=[],
        has_used_reconciliation_system=False,
        description="I need access to reconcile organization transactions.",
        requested_role="analyst",
        terms_acknowledgement=True,
        authorized_submission=False,
    )
    payload.update(overrides)
    return payload


def seed_membership_access_workspace(
    session_factory,
    *,
    account=None,
    organization_name="Existing SACCO",
    registration_number="REG-12345",
):
    organization_id = f"org-access-{uuid.uuid4().hex[:12]}"
    tenant_id = f"tenant-access-{uuid.uuid4().hex[:12]}"
    owner_id = f"owner-access-{uuid.uuid4().hex[:12]}"
    with session_factory() as session:
        owner = UserAccount(
            id=owner_id,
            tenant_id=tenant_id,
            username="Workspace Owner",
            email=f"{owner_id}@example.com",
            roles=["owner"],
            permissions=["manage:organization"],
            attributes={"email_verified": True, "organization_id": organization_id},
            status="active",
        )
        session.add_all([
            owner,
            Organization(
                id=organization_id,
                tenant_id=tenant_id,
                name=organization_name,
                slug=f"existing-sacco-{uuid.uuid4().hex[:8]}",
                owner_user_id=owner_id,
                status="active",
                onboarding_method="SELF_SERVICE",
                registration_number_digest=onboarding_workflow_routes._registration_digest(
                    registration_number,
                ),
            ),
        ])
        if account is not None:
            session.add(account)
        session.commit()
    return {
        "organization_id": organization_id,
        "tenant_id": tenant_id,
        "owner_id": owner_id,
        "registration_number": registration_number,
    }


def test_membership_access_request_links_existing_account_without_creating_a_second_account(
    public_contact_client,
):
    client, session_factory, _provider = public_contact_client
    workspace = seed_membership_access_workspace(session_factory)
    applicant = UserAccount(
        id="existing-access-applicant",
        tenant_id=workspace["tenant_id"],
        username="Amina Wanjiku",
        email="AMINA.WANJIKU@EXAMPLE.COM",
        roles=["analyst"],
        permissions=[],
        attributes={"email_verified": True},
        status="active",
    )
    with session_factory() as session:
        session.add(applicant)
        session.commit()

    response = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=membership_access_payload(registration_number=workspace["registration_number"]),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )

    assert response.status_code == 202
    body = response.get_json()
    assert body["status"] == "received"
    assert body["reference"].startswith("PG-ASSIST-")
    assert body["tracking_token"]
    with session_factory() as session:
        record = session.query(AssistedOnboardingRequest).filter_by(
            reference_number=body["reference"],
        ).one()
        assert record.request_type == "membership_access"
        assert record.requested_organization_id == workspace["organization_id"]
        assert record.requester_user_id == applicant.id
        assert record.requested_role == "analyst"
        assert session.query(UserAccount).filter(
            UserAccount.tenant_id == workspace["tenant_id"],
            UserAccount.canonical_email == "amina.wanjiku@example.com",
        ).count() == 1
        assert session.query(OrganizationMembership).filter_by(
            tenant_id=workspace["tenant_id"],
            organization_id=workspace["organization_id"],
            user_id=applicant.id,
            active=True,
        ).count() == 0
        assert session.query(OnboardingInAppNotification).filter_by(
            user_id=workspace["owner_id"],
            notification_type="organization_access_request",
        ).count() == 1
        assert session.query(CommunicationOutboxEntry).count() >= 2


def test_membership_access_rejects_ambiguous_organization_matches(public_contact_client):
    client, session_factory, _provider = public_contact_client
    workspace = seed_membership_access_workspace(session_factory)
    with session_factory() as session:
        session.add(Organization(
            id="ambiguous-organization",
            tenant_id="other-tenant",
            name="Existing SACCO",
            slug="ambiguous-existing-sacco",
            owner_user_id="other-owner",
            status="active",
            onboarding_method="SELF_SERVICE",
            registration_number_digest=onboarding_workflow_routes._registration_digest(
                workspace["registration_number"],
            ),
        ))
        session.commit()

    response = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=membership_access_payload(registration_number=workspace["registration_number"]),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )

    assert response.status_code == 404
    assert response.get_json()["error"] == "organization_unavailable"
    with session_factory() as session:
        assert session.query(AssistedOnboardingRequest).filter_by(
            request_type="membership_access",
        ).count() == 0


def test_existing_membership_and_pending_invitation_are_not_duplicated(
    public_contact_client,
):
    client, session_factory, _provider = public_contact_client
    workspace = seed_membership_access_workspace(session_factory)
    member = UserAccount(
        id="already-member",
        tenant_id=workspace["tenant_id"],
        username="Existing Member",
        email="Amina.Wanjiku@Example.com",
        roles=["analyst"],
        permissions=[],
        attributes={"email_verified": True, "organization_id": workspace["organization_id"]},
        status="active",
    )
    with session_factory() as session:
        session.add(member)
        session.flush()
        session.add(OrganizationMembership(
            id="existing-access-membership",
            tenant_id=workspace["tenant_id"],
            organization_id=workspace["organization_id"],
            user_id=member.id,
            role="analyst",
            active=True,
        ))
        session.commit()

    response = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=membership_access_payload(registration_number=workspace["registration_number"]),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert response.status_code == 202
    assert "reference" not in response.get_json()
    assert "tracking_token" not in response.get_json()
    with session_factory() as session:
        assert session.query(AssistedOnboardingRequest).filter_by(
            request_type="membership_access",
        ).count() == 0
        assert session.query(OrganizationMembership).filter_by(
            user_id=member.id,
            organization_id=workspace["organization_id"],
            active=True,
        ).count() == 1
        assert session.query(CommunicationOutboxEntry).count() == 1

    # A pending invitation is reused; no access request or second invitation is created.
    workspace = seed_membership_access_workspace(
        session_factory,
        organization_name="Invited SACCO",
        registration_number="REG-12346",
    )
    with session_factory() as session:
        session.add(OrganizationInvitation(
            id="access-already-invited",
            tenant_id=workspace["tenant_id"],
            organization_id=workspace["organization_id"],
            email="amina.wanjiku@example.com",
            role="analyst",
            invitation_type="team",
            purpose="TEAM_MEMBER",
            token_digest="a" * 64,
            status="pending",
            provider_status="accepted",
            invited_by_user_id=workspace["owner_id"],
            expires_at=datetime.now(UTC) + timedelta(days=7),
        ))
        session.commit()
    response = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=membership_access_payload(
            organization_name="Invited SACCO",
            registration_number=workspace["registration_number"],
        ),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert response.status_code == 202
    assert "reference" not in response.get_json()
    with session_factory() as session:
        assert session.query(AssistedOnboardingRequest).filter_by(
            request_type="membership_access",
        ).count() == 0
        assert session.query(OrganizationInvitation).filter_by(
            id="access-already-invited",
        ).count() == 1


def test_pending_membership_request_is_securely_reused_and_disabled_accounts_are_blocked(
    public_contact_client,
):
    client, session_factory, _provider = public_contact_client
    workspace = seed_membership_access_workspace(session_factory)
    payload = membership_access_payload(registration_number=workspace["registration_number"])
    first = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=payload,
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert first.status_code == 202

    duplicate = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=payload,
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert duplicate.status_code == 202
    assert "reference" not in duplicate.get_json()
    assert "tracking_token" not in duplicate.get_json()
    with session_factory() as session:
        assert session.query(AssistedOnboardingRequest).filter_by(
            request_type="membership_access",
        ).count() == 1

    blocked_workspace = seed_membership_access_workspace(
        session_factory,
        organization_name="Disabled SACCO",
        registration_number="REG-12347",
        account=UserAccount(
            id="disabled-access-applicant",
            tenant_id="tenant-temporary",
            username="Disabled User",
            email="Amina.Wanjiku@Example.com",
            roles=["analyst"],
            permissions=[],
            attributes={"email_verified": True},
            status="suspended",
        ),
    )
    with session_factory() as session:
        account = session.query(UserAccount).filter_by(id="disabled-access-applicant").one()
        account.tenant_id = blocked_workspace["tenant_id"]
        session.commit()
    blocked = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=membership_access_payload(
            organization_name="Disabled SACCO",
            registration_number=blocked_workspace["registration_number"],
        ),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert blocked.status_code == 202
    assert "reference" not in blocked.get_json()
    with session_factory() as session:
        assert session.query(AssistedOnboardingRequest).filter_by(
            requested_organization_id=blocked_workspace["organization_id"],
            request_type="membership_access",
        ).count() == 0


def test_rejected_membership_request_obeys_resubmission_policy(public_contact_client):
    client, session_factory, _provider = public_contact_client
    workspace = seed_membership_access_workspace(session_factory)
    with session_factory() as session:
        session.add(AssistedOnboardingRequest(
            id="previous-rejected-membership-request",
            reference_number="PG-ASSIST-2026-REJECTED01",
            idempotency_key=str(uuid.uuid4()),
            payload_fingerprint="a" * 64,
            idempotency_client_fingerprint="b" * 64,
            full_name="Amina Wanjiku",
            work_email="amina.wanjiku@example.com",
            organization_name="Existing SACCO",
            request_type="membership_access",
            requested_role="analyst",
            requested_organization_id=workspace["organization_id"],
            status="REJECTED",
            encrypted_details="encrypted",
            tracking_token_hash="c" * 64,
            tracking_expires_at=datetime.now(UTC) + timedelta(days=30),
            consent_at=datetime.now(UTC),
        ))
        session.commit()
    blocked = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=membership_access_payload(registration_number=workspace["registration_number"]),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert blocked.status_code == 202
    assert "reference" not in blocked.get_json()
    with session_factory() as session:
        assert session.query(AssistedOnboardingRequest).filter_by(
            requested_organization_id=workspace["organization_id"],
            request_type="membership_access",
        ).count() == 1
        previous = session.query(AssistedOnboardingRequest).filter_by(
            id="previous-rejected-membership-request",
        ).one()
        previous.resubmission_allowed = True
        session.commit()
    allowed = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=membership_access_payload(registration_number=workspace["registration_number"]),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert allowed.status_code == 202
    with session_factory() as session:
        assert session.query(AssistedOnboardingRequest).filter_by(
            requested_organization_id=workspace["organization_id"],
            request_type="membership_access",
        ).count() == 2


def _seed_catalog_platform_admins(session_factory):
    with session_factory() as session:
        session.add_all([
            UserAccount(
                id="catalog-ops-admin",
                tenant_id="system",
                username="Operations Admin",
                email="OPS.ADMIN@EXAMPLE.COM",
                roles=["platform-admin"],
                permissions=["manage:all_tenants"],
                attributes={"email_verified": True},
                status="active",
            ),
            UserAccount(
                id="catalog-unverified-ops-admin",
                tenant_id="system",
                username="Unverified Operations Admin",
                email="unverified.admin@example.com",
                roles=["platform-admin"],
                permissions=["manage:all_tenants"],
                attributes={"email_verified": False},
                status="active",
            ),
            UserAccount(
                id="catalog-unauthorized-ops-admin",
                tenant_id="system",
                username="Unauthorized Operations Admin",
                email="unauthorized.admin@example.com",
                roles=["admin"],
                permissions=["manage:all_tenants"],
                attributes={"email_verified": True},
                status="active",
            ),
        ])
        session.commit()


def test_public_contact_category_persists_and_routes_to_support(
    public_contact_client,
):
    client, session_factory, _provider = public_contact_client
    payload = {
        "full_name": "Amina Wanjiku",
        "work_email": "Amina.Wanjiku@Example.com",
        "phone": "+254712345678",
        "organization": "Example SACCO",
        "existing_customer": "yes",
        "category": "M-Pesa Integration Assistance",
        "preferred_contact_method": "whatsapp",
        "external_reference": "TXN-123",
        "subject": "M-Pesa integration",
        "message": "We need help configuring the PesaGuard M-Pesa integration.",
        "website": "",
        "privacy_consent": True,
    }
    response = client.post(
        "/contact",
        headers={"Idempotency-Key": str(uuid.uuid4())},
        json=payload,
    )
    assert response.status_code == 201
    with session_factory() as session:
        enquiry = session.query(PublicContactEnquiry).one()
        assert enquiry.enquiry_type == "support"
        assert enquiry.status == "open"
        assert enquiry.details_json["contact_category"] == "M-Pesa Integration Assistance"
        assert enquiry.details_json["phone"] == "+254712345678"
        assert enquiry.details_json["preferred_contact_method"] == "whatsapp"
        assert enquiry.details_json["external_reference"] == "TXN-123"


def test_public_contact_initial_attachment_is_persisted_privately(
    public_contact_client,
    monkeypatch,
):
    client, session_factory, _provider = public_contact_client
    import public_contact

    monkeypatch.setattr(public_contact, "scan_request_attachment", lambda stream: None)
    class FakeR2ObjectStore:
        def put_stream(self, object_key, stream, content_type):
            return None
    monkeypatch.setattr(public_contact, "R2ObjectStore", FakeR2ObjectStore)
    response = client.post(
        "/contact",
        headers={"Idempotency-Key": str(uuid.uuid4())},
        data={
            "full_name": "Amina Wanjiku",
            "work_email": "Amina.Wanjiku@Example.com",
            "phone": "+254712345678",
            "organization": "Example SACCO",
            "existing_customer": "yes",
            "category": "General Inquiry",
            "preferred_contact_method": "email",
            "external_reference": "GEN-123",
            "subject": "General enquiry",
            "message": "Please help us understand PesaGuard product capabilities.",
            "website": "",
            "privacy_consent": "true",
            "attachments": (io.BytesIO(b"%PDF-1.4\nattachment"), "evidence.pdf"),
        },
        content_type="multipart/form-data",
    )
    assert response.status_code == 201, response.get_json()
    with session_factory() as session:
        enquiry = session.query(PublicContactEnquiry).one()
        attachment = session.query(RequestAttachment).filter_by(request_id=enquiry.id).one()
        assert attachment.visibility == "customer"
        assert attachment.storage_status == "stored"
        assert attachment.file_name == "evidence.pdf"
        assert attachment.object_key.startswith("public-requests/pesaguard-public-contact/")


def test_legacy_owner_application_duplicate_remains_operations_flagged(
    public_contact_client,
):
    client, session_factory, _provider = public_contact_client
    payload = valid_assisted_onboarding_payload(
        request_type="access_application",
        work_email="pending@example.com",
        organization_name="Pending SACCO",
        terms_acknowledgement=True,
        authorized_submission=True,
    )
    first = client.post(
        "/auth/onboarding/public/assisted-requests",
        headers={"Idempotency-Key": str(uuid.uuid4())},
        json=payload,
    )
    assert first.status_code == 201
    second = client.post(
        "/auth/onboarding/public/assisted-requests",
        headers={"Idempotency-Key": str(uuid.uuid4())},
        json=payload,
    )
    assert second.status_code == 201
    assert "possible_duplicate" not in second.get_json()
    assert "duplicate_reference" not in second.get_json()
    with session_factory() as session:
        requests = session.query(AssistedOnboardingRequest).order_by(
            AssistedOnboardingRequest.created_at.asc(),
        ).all()
        assert len(requests) == 2
        assert requests[1].possible_duplicate is True
        assert requests[1].duplicate_reference == requests[0].reference_number


def test_registered_access_account_routes_to_sign_in_before_application_creation(
    public_contact_client,
):
    client, session_factory, _provider = public_contact_client
    with session_factory() as session:
        account = UserAccount(
            id="existing-owner",
            tenant_id="tenant-existing",
            username="Existing Owner",
            email="owner@example.com",
            roles=["owner"],
            permissions=["manage:organizations"],
            attributes={"email_verified": True, "onboarding_completed": True},
            status="active",
        )
        session.add(account)
        session.flush()
        session.add(Organization(
            id="org_existing",
            tenant_id="tenant-existing",
            name="Existing SACCO",
            slug="existing-sacco",
            status="active",
            onboarding_method="ASSISTED",
        ))
        session.add(OrganizationMembership(
            id="membership-existing-owner",
            tenant_id="tenant-existing",
            user_id=account.id,
            organization_id="org_existing",
            role="owner",
            active=True,
        ))
        session.commit()

    response = client.post(
        "/auth/onboarding/public/assisted-requests",
        headers={"Idempotency-Key": str(uuid.uuid4())},
        json=valid_assisted_onboarding_payload(
            request_type="access_application",
            work_email="OWNER@EXAMPLE.COM",
            organization_name="Existing SACCO",
            terms_acknowledgement=True,
            authorized_submission=True,
        ),
    )
    assert response.status_code == 409
    payload = response.get_json()
    assert payload["existing_account"] is True
    assert payload["action"] == "sign_in"
    with session_factory() as session:
        assert session.query(AssistedOnboardingRequest).count() == 0


def test_pending_invitation_routes_to_accept_invitation(
    public_contact_client,
):
    client, session_factory, _provider = public_contact_client
    with session_factory() as session:
        session.add(Organization(
            id="org_pending_invitation",
            tenant_id="tenant-pending",
            name="Invited SACCO",
            slug="invited-sacco",
            status="active",
            onboarding_method="ASSISTED",
        ))
        session.add(OrganizationInvitation(
            id="invitation_pending",
            tenant_id="tenant-pending",
            organization_id="org_pending_invitation",
            email="invited@example.com",
            role="analyst",
            invitation_type="team",
            purpose="TEAM_MEMBER",
            token_digest="a" * 64,
            status="pending",
            invited_by_user_id="inviter",
            expires_at=datetime.now(UTC) + timedelta(days=7),
        ))
        session.commit()

    response = client.post(
        "/auth/onboarding/public/assisted-requests",
        headers={"Idempotency-Key": str(uuid.uuid4())},
        json=valid_assisted_onboarding_payload(
            request_type="access_application",
            work_email="INVITED@EXAMPLE.COM",
            organization_name="Invited SACCO",
            terms_acknowledgement=True,
            authorized_submission=True,
        ),
    )
    assert response.status_code == 409
    payload = response.get_json()
    assert payload["action"] == "accept_invitation"
    assert payload["next"] == "/accept-invite"
    with session_factory() as session:
        assert session.query(AssistedOnboardingRequest).count() == 0


def test_unverified_registered_account_routes_to_verification(
    public_contact_client,
):
    client, session_factory, _provider = public_contact_client
    with session_factory() as session:
        session.add(UserAccount(
            id="existing-unverified",
            tenant_id="tenant-unverified",
            username="Unverified Owner",
            email="unverified@example.com",
            roles=["owner"],
            permissions=["manage:organizations"],
            attributes={"email_verified": False, "onboarding_completed": False},
            status="pending_verification",
        ))
        session.commit()

    response = client.post(
        "/auth/onboarding/public/assisted-requests",
        headers={"Idempotency-Key": str(uuid.uuid4())},
        json=valid_assisted_onboarding_payload(
            request_type="access_application",
            work_email="UNVERIFIED@EXAMPLE.COM",
            terms_acknowledgement=True,
            authorized_submission=True,
        ),
    )
    assert response.status_code == 409
    payload = response.get_json()
    assert payload["action"] == "resume_verification"
    assert payload["next"] == "/verify-email"
    with session_factory() as session:
        assert session.query(AssistedOnboardingRequest).count() == 0


def test_registered_incomplete_account_routes_to_onboarding(
    public_contact_client,
):
    client, session_factory, _provider = public_contact_client
    with session_factory() as session:
        session.add(UserAccount(
            id="existing-incomplete",
            tenant_id="tenant-incomplete",
            username="Incomplete Owner",
            email="incomplete@example.com",
            roles=["owner"],
            permissions=["manage:organizations"],
            attributes={"email_verified": True, "onboarding_completed": False},
            status="active",
        ))
        session.commit()

    response = client.post(
        "/auth/onboarding/public/assisted-requests",
        headers={"Idempotency-Key": str(uuid.uuid4())},
        json=valid_assisted_onboarding_payload(
            request_type="access_application",
            work_email="INCOMPLETE@EXAMPLE.COM",
            terms_acknowledgement=True,
            authorized_submission=True,
        ),
    )
    assert response.status_code == 409
    payload = response.get_json()
    assert payload["action"] == "resume_onboarding"
    assert payload["next"] == "/onboarding"
    with session_factory() as session:
        assert session.query(AssistedOnboardingRequest).count() == 0


def test_assisted_request_is_idempotent_and_tracking_is_authorized(
    public_contact_client,
    monkeypatch,
):
    client, session_factory, _provider = public_contact_client
    monkeypatch.delenv("NEXT_PUBLIC_SITE_URL", raising=False)
    monkeypatch.delenv("PESAGUARD_PUBLIC_SITE_URL", raising=False)
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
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
        assert session.query(CommunicationOutboxEntry).count() == 1
        acknowledgement = session.query(CommunicationNotification).filter_by(
            template_id="email.catalog.assisted_onboarding_confirmation",
            recipient="amina.wanjiku@example.com",
        ).one()
        assert acknowledgement.recipient == "amina.wanjiku@example.com"
        assert "We received your PesaGuard onboarding request" in acknowledgement.message
        assert "Example SACCO" in acknowledgement.message
        assert "Your request was received and recorded." in acknowledgement.message
        assert "The PesaGuard team will review the request and contact you." in acknowledgement.message
        email_markup = acknowledgement.metadata_json["html"]
        assert "View request status" in email_markup
        assert (
            f"http://127.0.0.1:3000/assisted-onboarding/track"
            f"?reference={result['reference']}#token={result['tracking_token']}"
            in email_markup
        )
    finally:
        session.close()


def test_stale_assisted_requests_expire_once_and_notify_applicant(
    public_contact_client,
):
    import assisted_onboarding_intake

    client, session_factory, provider = public_contact_client
    submitted = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=valid_assisted_onboarding_payload(),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert submitted.status_code == 201
    now = datetime(2026, 12, 5, tzinfo=UTC)
    last_activity = now - timedelta(days=31)
    with session_factory() as session:
        item = session.query(AssistedOnboardingRequest).filter_by(
            work_email="amina.wanjiku@example.com",
        ).one()
        request_id = item.id
        item.updated_at = last_activity
        session.commit()

    assert assisted_onboarding_intake.expire_stale_assisted_requests(
        session_factory,
        now=now,
        provider=provider,
    ) == 1
    assert assisted_onboarding_intake.expire_stale_assisted_requests(
        session_factory,
        now=now,
        provider=provider,
    ) == 0

    with session_factory() as session:
        item = session.query(AssistedOnboardingRequest).filter_by(id=request_id).one()
        assert item.status == "EXPIRED"
        assert item.expired_at.replace(tzinfo=UTC) == now
        expiration_event = session.query(AssistedOnboardingRequestEvent).filter_by(
            request_id=request_id,
            event_type="request_expired",
        ).one()
        assert expiration_event.from_status == "RECEIVED"
        assert expiration_event.to_status == "EXPIRED"
        assert expiration_event.details["reason"] == "inactive_for_30_days"
        notice = session.query(CommunicationNotification).filter_by(
            idempotency_key=f"assisted-request:{request_id}:review:expired:2026-12-05",
        ).one()
        assert notice.recipient == "amina.wanjiku@example.com"
        assert "expired after 30 days" in notice.message


def test_assisted_request_catalog_email_targets_verified_platform_admins_once(
    public_contact_client,
    monkeypatch,
):
    client, session_factory, _provider = public_contact_client
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    monkeypatch.delenv("PESAGUARD_ADMIN_APP_URL", raising=False)
    _seed_catalog_platform_admins(session_factory)
    key = str(uuid.uuid4())
    payload = valid_assisted_onboarding_payload()
    response = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=payload,
        headers={"Idempotency-Key": key},
    )
    assert response.status_code == 201
    reference = response.get_json()["reference"]
    replay = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=payload,
        headers={"Idempotency-Key": key},
    )
    assert replay.status_code == 201
    assert replay.get_json()["reference"] == reference

    with session_factory() as session:
        notification = session.query(CommunicationNotification).filter_by(
            template_id="email.catalog.assisted_onboarding_request_received",
        ).one()
        assert notification.tenant_id == "system"
        assert notification.recipient == "ops.admin@example.com"
        assert "Example SACCO" in notification.metadata_json["subject"]
        assert "Example SACCO" in notification.message
        assert "Amina Wanjiku" in notification.message
        assert "Amina.Wanjiku@example.com" not in notification.message
        assert "amina.wanjiku@example.com" in notification.message
        assert "We need help preparing our registration and integration." in notification.message
        assert "Configuring M-Pesa integration" in notification.message
        assert response.get_json()["tracking_token"] not in notification.message
        assert (
            f"http://127.0.0.1:5174/onboarding/access-requests?reference={reference}"
            in notification.message
        )
        assert session.query(CommunicationNotification).filter_by(
            idempotency_key=(
                f"assisted-request:{notification.correlation_id}:operations"
            ),
        ).count() == 0
        assert session.query(CommunicationOutboxEntry).count() == 2
        assert session.query(CommunicationOutboxEntry).filter_by(
            notification_id=notification.id,
        ).count() == 1
        assert session.query(CommunicationNotification).filter(
            CommunicationNotification.template_id
            == "email.catalog.assisted_onboarding_request_received",
            CommunicationNotification.recipient.in_({
                "unverified.admin@example.com",
                "unauthorized.admin@example.com",
            }),
        ).count() == 0


def test_access_application_without_platform_admin_queues_operations_fallback(
    public_contact_client, monkeypatch,
):
    client, session_factory, _provider = public_contact_client
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    key = str(uuid.uuid4())
    payload = valid_assisted_onboarding_payload(
        request_type="access_application",
        terms_acknowledgement=True,
        authorized_submission=True,
    )
    response = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=payload,
        headers={"Idempotency-Key": key},
    )
    assert response.status_code == 201
    assert response.get_json()["notifications_queued"] is True
    replay = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=payload,
        headers={"Idempotency-Key": key},
    )
    assert replay.status_code == 201
    with session_factory() as session:
        record = session.query(AssistedOnboardingRequest).filter_by(
            reference_number=response.get_json()["reference"],
        ).one()
        fallback = session.query(CommunicationNotification).filter_by(
            idempotency_key=f"assisted-request:{record.id}:operations",
        ).one()
        assert fallback.recipient == "sales@example.com"
        assert "Review request:" in fallback.message
        assert record.reference_number in fallback.message
        assert session.query(CommunicationNotification).filter_by(
            idempotency_key=f"assisted-request:{record.id}:operations",
        ).count() == 1


def test_access_application_catalog_email_uses_operations_review_route(
    public_contact_client,
    monkeypatch,
):
    client, session_factory, _provider = public_contact_client
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    monkeypatch.delenv("PESAGUARD_ADMIN_APP_URL", raising=False)
    monkeypatch.delenv("PESAGUARD_PUBLIC_SITE_URL", raising=False)
    monkeypatch.delenv("NEXT_PUBLIC_SITE_URL", raising=False)
    _seed_catalog_platform_admins(session_factory)
    key = str(uuid.uuid4())
    payload = valid_assisted_onboarding_payload(
        request_type="access_application",
        requested_role="owner",
        terms_acknowledgement=True,
        authorized_submission=True,
    )
    invalid_role = client.post(
        "/auth/onboarding/public/assisted-requests",
        json={**payload, "requested_role": "analyst"},
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert invalid_role.status_code == 400
    assert invalid_role.get_json()["fields"]["requested_role"]
    response = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=payload,
        headers={"Idempotency-Key": key},
    )
    assert response.status_code == 201
    reference = response.get_json()["reference"]
    replay = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=payload,
        headers={"Idempotency-Key": key},
    )
    assert replay.status_code == 201

    with session_factory() as session:
        notification = session.query(CommunicationNotification).filter_by(
            template_id="email.catalog.new_organization_submission",
        ).one()
        assert notification.recipient == "ops.admin@example.com"
        assert "New organization access request - Example SACCO" in notification.metadata_json["subject"]
        assert f"http://127.0.0.1:5174/onboarding/access-requests?reference={reference}" in notification.message
        assert "Not submitted at access-application intake." in notification.message
        assert "Not configured" in notification.message
        assert session.query(CommunicationNotification).filter_by(
            idempotency_key=(
                f"assisted-request:{notification.correlation_id}:operations"
            ),
        ).count() == 0
        assert session.query(CommunicationOutboxEntry).count() == 2
        assert session.query(CommunicationNotification).filter_by(
            template_id="email.catalog.new_organization_submission",
        ).count() == 1
        customer_acknowledgement = session.query(CommunicationNotification).filter_by(
            template_id="email.catalog.organization_application_submitted",
        ).one()
        assert "requested role: owner" in customer_acknowledgement.message.lower()
        assert "does not activate a workspace" in customer_acknowledgement.message.lower()
        assert "under review by pesaguard" in customer_acknowledgement.message.lower()
        assert "Requested role: owner" in notification.message
        assert "Job title: Finance manager" in notification.message
        assert "Applicant's reason for requesting access" in notification.message
        assert "request additional information, approve, or reject" in notification.message
        in_app_notice = session.query(OnboardingInAppNotification).filter_by(
            notification_type="access_request",
        ).one()
        assert in_app_notice.title == "New organization access request"
        assert reference in in_app_notice.message
        assert in_app_notice.href.endswith(
            f"/onboarding/access-requests?reference={reference}",
        )
        tracking_url = (
            "http://127.0.0.1:3000/assisted-onboarding/track"
            f"?reference={reference}#token={response.get_json()['tracking_token']}"
        )
        assert tracking_url in customer_acknowledgement.metadata_json["html"]
        assert session.query(CommunicationNotification).filter_by(
            template_id="email.catalog.assisted_onboarding_request_received",
        ).count() == 0
        in_app = session.query(OnboardingInAppNotification).filter_by(
            notification_type="organization_access_request_submitted",
        ).all()
        assert len(in_app) == 1
        assert in_app[0].user_id == "catalog-ops-admin"
        assert reference in in_app[0].href


def test_assisted_request_retry_requeues_failed_confirmation_email(
    public_contact_client,
    monkeypatch,
):
    import assisted_onboarding_intake
    import importlib

    client, session_factory, _provider = public_contact_client
    communications_catalog = importlib.import_module("communications.email_catalog")
    qualified_catalog = importlib.import_module(
        "pesaguard_backend_pipeline.communications.email_catalog"
    )
    queue_catalog_email = communications_catalog._queue_catalog_email
    failed_first_enqueue = True

    def fail_first_enqueue(*args, **kwargs):
        nonlocal failed_first_enqueue
        if failed_first_enqueue:
            failed_first_enqueue = False
            raise ValueError("email queue unavailable")
        return queue_catalog_email(*args, **kwargs)

    monkeypatch.setattr(communications_catalog, "_queue_catalog_email", fail_first_enqueue)
    monkeypatch.setattr(qualified_catalog, "_queue_catalog_email", fail_first_enqueue)
    key = str(uuid.uuid4())
    payload = valid_assisted_onboarding_payload()
    headers = {"Idempotency-Key": key}

    first_response = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=payload,
        headers=headers,
    )
    assert first_response.status_code == 201
    assert failed_first_enqueue is False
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
        assert session.query(CommunicationOutboxEntry).count() == 1


def test_access_application_requires_acknowledgements_and_persists_organization_details(
    public_contact_client,
    monkeypatch,
):
    client, session_factory, _provider = public_contact_client
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    monkeypatch.delenv("PESAGUARD_ADMIN_APP_URL", raising=False)
    monkeypatch.delenv("PESAGUARD_PUBLIC_SITE_URL", raising=False)
    monkeypatch.delenv("NEXT_PUBLIC_SITE_URL", raising=False)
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
        assert record.request_type == "access_application"
        assert record.possible_duplicate is False
        details = json.loads(decrypt_value(record.encrypted_details))
        assert details["request_type"] == "access_application"
        assert details["department"] == "Finance operations"
        assert details["trading_name"] == "Example"
        assert details["operating_address"] == "1 Finance Road, Nairobi"
        assert details["terms_acknowledgement"] is True
        assert details["authorized_submission"] is True
        acknowledgement = session.query(CommunicationNotification).filter_by(
            template_id="email.catalog.organization_application_submitted",
            correlation_id=record.id,
        ).one()
        assert "Hi Amina," in acknowledgement.message
        assert "application to set up Example SACCO on PesaGuard" in acknowledgement.message
        assert f"Request reference: {record.reference_number}" in acknowledgement.message
        assert "requested role: owner" in acknowledgement.message.lower()
        assert "Status: Under review" in acknowledgement.message
        assert "What happens next?" in acknowledgement.message
        assert "does not activate a workspace" in acknowledgement.message
        assert "https://www.pesaguard.co.ke" in acknowledgement.message


def test_unified_organization_request_scans_stores_and_requires_certificate_review(
    public_contact_client, monkeypatch,
):
    import assisted_onboarding_intake as intake

    client, session_factory, _provider = public_contact_client
    stored = {}

    class FakeObjectStore:
        def put_stream(self, key, stream, content_type):
            stored[key] = (stream.read(), content_type)

        def open_stream(self, key):
            return io.BytesIO(stored[key][0])

        def delete(self, key):
            stored.pop(key, None)

    monkeypatch.setattr(intake, "R2ObjectStore", FakeObjectStore)
    monkeypatch.setattr(intake, "scan_request_attachment", lambda _stream: None)
    monkeypatch.setenv("PESAGUARD_EMAIL_DELIVERY_ENCRYPTION_KEY", base64.b64encode(b"k" * 32).decode())
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    _seed_catalog_platform_admins(session_factory)
    application = {
        "full_name": "Amina Wanjiku",
        "work_email": " AMINA.WANJIKU@EXAMPLE.COM ",
        "phone": "+254712345678",
        "organization_name": "Example SACCO",
        "organization_type": "SACCO",
        "registration_number": "C.12345",
        "country": "Kenya",
        "terms_acknowledgement": True,
        "authorized_submission": True,
        "consent": True,
        "website_honeypot": "",
    }
    key = str(uuid.uuid4())

    certificate_bytes = b"%PDF-1.7\ncertificate"

    def submit(content=certificate_bytes):
        return client.post(
            "/auth/onboarding/public/organization-applications",
            data={"application": json.dumps(application), "certificate": (io.BytesIO(content), "registration.pdf", "application/pdf")},
            content_type="multipart/form-data",
            headers={"Idempotency-Key": key},
        )

    first = submit()
    assert first.status_code == 201
    receipt = first.get_json()
    assert receipt["status"] == "received"
    replay = submit()
    assert replay.status_code == 201
    assert replay.get_json()["reference"] == first.get_json()["reference"]
    assert len(stored) == 1
    key = str(uuid.uuid4())
    second_application = submit()
    assert second_application.status_code == 409
    assert second_application.get_json()["error"] == "application_already_exists"
    assert len(stored) == 1
    with session_factory() as session:
        item = session.query(AssistedOnboardingRequest).one()
        assert item.reference_number == receipt["reference"]
        assert item.full_name == application["full_name"]
        assert item.work_email == application["work_email"].strip().lower()
        assert item.organization_name == application["organization_name"]
        assert item.request_type == "access_application"
        assert item.status == "RECEIVED"
        assert item.consent_at is not None
        assert item.tracking_token_hash == hashlib.sha256(
            receipt["tracking_token"].encode("utf-8"),
        ).hexdigest()
        details = json.loads(decrypt_value(item.encrypted_details))
        expected = {
            field: value for field, value in application.items()
            if field not in {"consent", "work_email", "website_honeypot"}
        }
        expected["work_email"] = item.work_email
        assert {field: details[field] for field in expected} == expected
        assert "website_honeypot" not in details
        assert details["intake_version"] == "unified_v1"
        assert details["certificate"]["review_status"] == "pending_review"
        applicant_email = session.query(CommunicationNotification).filter_by(
            template_id="email.catalog.organization_application_submitted",
            correlation_id=item.id,
        ).one()
        admin_email = session.query(CommunicationNotification).filter_by(
            template_id="email.catalog.new_organization_submission",
            correlation_id=item.id,
        ).one()
        for notification in (applicant_email, admin_email):
            assert "Registration certificate received; pending verification." in notification.message
            assert "Not submitted at access-application intake." not in notification.message
        assert "Track application:" in applicant_email.message
        digest = hashlib.sha256(certificate_bytes).hexdigest()
        assert details["certificate_sha256"] == digest
        assert details["certificate"]["sha256"] == digest
        assert details["certificate"]["file_name"] == "registration.pdf"
        assert details["certificate"]["content_type"] == "application/pdf"
        object_key = details["certificate"]["object_key"]
        assert object_key == f"organization-applications/{item.id}/{digest}"
        assert stored[object_key][1] == "application/octet-stream"
        assert not stored[object_key][0].startswith(b"%PDF-")
        assert decrypt_document_bytes(stored[object_key][0], object_key=object_key) == certificate_bytes
        assert details["certificate"]["encryption"] == "AES-256-GCM-v1"
        request_id = item.id

    principal = User("operations-admin", "operations-admin", "ops-tenant", ["super-admin"], ["manage:all_tenants"])
    monkeypatch.setattr(AuthRBAC, "verify_token", classmethod(lambda _cls, _token: principal))
    monkeypatch.setattr(AuthRBAC, "check_permission", classmethod(lambda _cls, user, permission: permission in user.permissions))
    admin_headers = {"Authorization": "Bearer assisted-test-token"}
    details_response = client.get(f"/auth/onboarding/admin/assisted-requests/{request_id}", headers=admin_headers)
    assert details_response.status_code == 200
    assert "object_key" not in details_response.get_json()["request"]["details"]["certificate"]
    blocked = client.patch(
        f"/auth/onboarding/admin/assisted-requests/{request_id}",
        json={"status": "APPROVED", "customer_visible_update": "Approved after review."},
        headers={**admin_headers, "Idempotency-Key": str(uuid.uuid4())},
    )
    assert blocked.status_code == 409
    assert blocked.get_json()["error"] == "certificate_verification_required"
    reviewed = client.post(
        f"/auth/onboarding/admin/assisted-requests/{request_id}/certificate/review",
        json={"decision": "verified"},
        headers={**admin_headers, "Idempotency-Key": str(uuid.uuid4())},
    )
    assert reviewed.status_code == 200
    download = client.get(f"/auth/onboarding/admin/assisted-requests/{request_id}/certificate", headers=admin_headers)
    assert download.status_code == 200
    assert download.data == certificate_bytes
    encrypted_bytes, encrypted_type = stored[object_key]
    stored[object_key] = (encrypted_bytes[:-1] + bytes([encrypted_bytes[-1] ^ 1]), encrypted_type)
    tampered_download = client.get(f"/auth/onboarding/admin/assisted-requests/{request_id}/certificate", headers=admin_headers)
    assert tampered_download.status_code == 503
    stored[object_key] = (encrypted_bytes, encrypted_type)
    monkeypatch.setattr(intake, "_invitation_email", lambda **_kwargs: SimpleNamespace(ok=True))
    started = client.patch(
        f"/auth/onboarding/admin/assisted-requests/{request_id}",
        json={"status": "IN_PROGRESS", "customer_visible_update": "Reviewing your organization."},
        headers={**admin_headers, "Idempotency-Key": str(uuid.uuid4())},
    )
    assert started.status_code == 200
    approved = client.patch(
        f"/auth/onboarding/admin/assisted-requests/{request_id}",
        json={"status": "APPROVED", "customer_visible_update": "Your registration was approved."},
        headers={**admin_headers, "Idempotency-Key": str(uuid.uuid4())},
    )
    assert approved.status_code == 200, approved.get_json()
    assert approved.get_json()["invitation_email_accepted"] is True
    with session_factory() as session:
        assert session.query(Organization).count() == 1
        assert session.query(AssistedOnboardingCase).count() == 1
        assert session.query(OrganizationInvitation).count() == 1
        organization = session.query(Organization).one()
        assert organization.tenant_id != "ops-tenant"
        assert session.query(OrganizationInvitation).one().tenant_id == organization.tenant_id
        submission = session.query(OnboardingSubmission).one()
        assert submission.tenant_id == organization.tenant_id
        assert submission.metadata_json["direct_access"] is True
        assert submission.application_status == "INVITED"


def test_unified_organization_request_rejects_invalid_certificate(public_contact_client, monkeypatch):
    import assisted_onboarding_intake as intake

    client, session_factory, _provider = public_contact_client
    monkeypatch.setattr(intake, "scan_request_attachment", lambda _stream: None)
    response = client.post(
        "/auth/onboarding/public/organization-applications",
        data={
            "application": json.dumps({
                "full_name": "Amina Wanjiku", "work_email": "amina@example.com", "phone": "+254712345678",
                "organization_name": "Example SACCO", "organization_type": "SACCO",
                "registration_number": "C.12345", "country": "Kenya",
                "terms_acknowledgement": True, "authorized_submission": True, "consent": True,
            }),
            "certificate": (io.BytesIO(b"not a PDF"), "registration.pdf", "application/pdf"),
        },
        content_type="multipart/form-data",
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert response.status_code == 400
    with session_factory() as session:
        assert session.query(AssistedOnboardingRequest).count() == 0


def test_legacy_public_onboarding_cannot_create_organization_request_in_staging(
    public_contact_client, monkeypatch,
):
    client, session_factory, _provider = public_contact_client
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "staging")
    response = client.post(
        "/auth/onboarding/public/assisted-requests",
        json={**valid_assisted_onboarding_payload(),
              "request_type": "access_application",
              "terms_acknowledgement": True,
              "authorized_submission": True},
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert response.status_code == 410
    assert response.get_json()["error"] == "request_access_required"
    with session_factory() as session:
        assert session.query(AssistedOnboardingRequest).count() == 0


@pytest.mark.parametrize("scanner_error,expected_status", [
    (AttachmentMalwareDetected, 422),
    (AttachmentScannerUnavailable, 503),
])
def test_unified_organization_request_fails_closed_on_scanner_result(
    public_contact_client, monkeypatch, scanner_error, expected_status,
):
    import assisted_onboarding_intake as intake

    client, session_factory, _provider = public_contact_client
    def deny_upload(_stream):
        raise scanner_error("private scanner detail")
    monkeypatch.setattr(intake, "scan_request_attachment", deny_upload)
    response = client.post(
        "/auth/onboarding/public/organization-applications",
        data={
            "application": json.dumps({
                "full_name": "Amina Wanjiku", "work_email": "amina@example.com", "phone": "+254712345678",
                "organization_name": "Example SACCO", "organization_type": "SACCO",
                "registration_number": "C.12345", "country": "Kenya",
                "terms_acknowledgement": True, "authorized_submission": True, "consent": True,
            }),
            "certificate": (io.BytesIO(b"%PDF-1.7\nexample"), "registration.pdf", "application/pdf"),
        },
        content_type="multipart/form-data",
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert response.status_code == expected_status
    assert "private scanner detail" not in response.get_data(as_text=True)
    with session_factory() as session:
        assert session.query(AssistedOnboardingRequest).count() == 0


def test_access_application_duplicate_is_flagged_for_operations_only(
    public_contact_client,
    monkeypatch,
):
    client, session_factory, _provider = public_contact_client
    _seed_catalog_platform_admins(session_factory)
    monkeypatch.delenv("PESAGUARD_ADMIN_APP_URL", raising=False)
    first = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=valid_assisted_onboarding_payload(
            request_type="access_application",
            terms_acknowledgement=True,
            authorized_submission=True,
        ),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert first.status_code == 201

    second_key = str(uuid.uuid4())
    second_payload = valid_assisted_onboarding_payload(
        request_type="access_application",
        work_email=" AMINA.WANJIKU@EXAMPLE.COM ",
        organization_name=" example  sacco ",
        registration_number="c12345",
        terms_acknowledgement=True,
        authorized_submission=True,
    )
    second = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=second_payload,
        headers={"Idempotency-Key": second_key},
    )
    assert second.status_code == 201
    second_result = second.get_json()
    assert "possible_duplicate" not in second_result
    assert "duplicate_reference" not in second_result

    replay = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=second_payload,
        headers={"Idempotency-Key": second_key},
    )
    assert replay.status_code == 201
    assert replay.get_json()["reference"] == second_result["reference"]

    principal = User(
        "operations-admin",
        "operations-admin",
        "ops-tenant",
        ["super-admin"],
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
    headers = {"Authorization": "Bearer assisted-test-token"}

    queue = client.get(
        "/auth/onboarding/admin/assisted-requests"
        "?request_type=access_application&possible_duplicate=true",
        headers=headers,
    )
    assert queue.status_code == 200
    assert queue.get_json()["total"] == 1
    duplicate = queue.get_json()["items"][0]
    assert duplicate["reference"] == second_result["reference"]
    assert duplicate["request_type"] == "access_application"
    assert duplicate["possible_duplicate"] is True
    assert duplicate["duplicate_reference"] == first.get_json()["reference"]
    assert duplicate["duplicate_match_reasons"] == [
        "email",
        "organization_name",
        "registration_number",
    ]

    with session_factory() as session:
        record = session.query(AssistedOnboardingRequest).filter_by(
            reference_number=second_result["reference"],
        ).one()
        assert record.organization_name_fingerprint
        assert record.registration_number_fingerprint
        flagged_event = session.query(AssistedOnboardingRequestEvent).filter_by(
            request_id=record.id,
            event_type="possible_duplicate_flagged",
        ).one()
        assert flagged_event.details == {
            "matched_reference": first.get_json()["reference"],
            "match_reasons": ["email", "organization_name", "registration_number"],
        }
        assert "email" not in flagged_event.details
        operations_email = session.query(CommunicationNotification).filter_by(
            template_id="email.catalog.new_organization_submission",
            correlation_id=record.id,
        ).one()
        assert "Possible duplicate flagged for Operations review" in operations_email.message
        assert first.get_json()["reference"] in operations_email.message
        assert (
            f"http://127.0.0.1:5174/onboarding/access-requests"
            f"?reference={second_result['reference']}"
            in operations_email.message
        )
        assert record.reference_number in operations_email.message
        requester_email = session.query(CommunicationNotification).filter_by(
            template_id="email.catalog.organization_application_submitted",
        ).filter(
            CommunicationNotification.idempotency_key.contains(record.id),
        ).one()
        assert "Possible duplicate" not in requester_email.message


def test_access_request_overview_filters_reviewer_assignment_and_private_notes(
    public_contact_client,
    monkeypatch,
):
    client, session_factory, _provider = public_contact_client
    created = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=valid_assisted_onboarding_payload(
            request_type="access_application",
            organization_name="Overview Example SACCO",
            terms_acknowledgement=True,
            authorized_submission=True,
        ),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert created.status_code == 201
    reference = created.get_json()["reference"]
    with session_factory() as session:
        record = session.query(AssistedOnboardingRequest).filter_by(
            reference_number=reference,
        ).one()
        request_id = record.id
        reviewer = UserAccount(
            id="access-reviewer",
            tenant_id="system",
            username="Access Reviewer",
            email="reviewer@example.test",
            roles=["super-admin"],
            permissions=["manage:all_tenants"],
            attributes={"email_verified": True},
            status="active",
        )
        session.add(reviewer)
        session.commit()

    principal = User(
        "operations-admin",
        "operations-admin",
        "ops-tenant",
        ["super-admin"],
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
    headers = {"Authorization": "Bearer assisted-test-token"}

    overview = client.get(
        "/auth/onboarding/admin/assisted-requests/overview",
        headers=headers,
    )
    assert overview.status_code == 200
    assert overview.get_json()["total"] == 1
    assert overview.get_json()["status_counts"]["RECEIVED"] == 1
    assert overview.get_json()["recent_requests"][0]["reference"] == reference
    assert overview.get_json()["review_workload"]["unassigned"] == 1

    filtered = client.get(
        "/auth/onboarding/admin/assisted-requests"
        "?organization=Overview%20Example&requested_role=owner",
        headers=headers,
    )
    assert filtered.status_code == 200
    assert filtered.get_json()["total"] == 1

    assignment = client.post(
        f"/auth/onboarding/admin/assisted-requests/{request_id}/reviewer",
        json={"reviewer_id": "access-reviewer"},
        headers={**headers, "Idempotency-Key": str(uuid.uuid4())},
    )
    assert assignment.status_code == 200
    note = client.post(
        f"/auth/onboarding/admin/assisted-requests/{request_id}/notes",
        json={"note": "Internal review only"},
        headers={**headers, "Idempotency-Key": str(uuid.uuid4())},
    )
    assert note.status_code == 201

    detail = client.get(
        f"/auth/onboarding/admin/assisted-requests/{request_id}",
        headers=headers,
    )
    assert detail.status_code == 200
    assert detail.get_json()["request"]["assigned_reviewer"] == "reviewer@example.test"
    assert any(
        event["event_type"] == "internal_note_added"
        and event["details"]["note"] == "Internal review only"
        for event in detail.get_json()["events"]
    )
    tracker = client.post(
        "/auth/onboarding/public/assisted-requests/status",
        json={
            "reference": reference,
            "tracking_token": created.get_json()["tracking_token"],
        },
    )
    assert tracker.status_code == 200
    assert "Internal review only" not in json.dumps(tracker.get_json())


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
        assert session.query(CommunicationOutboxEntry).count() == 2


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
    with session_factory() as session:
        session.add(UserAccount(
            id="operations-admin", tenant_id="ops-tenant", username="Operations Admin",
            email="ops.admin@example.com", canonical_email="ops.admin@example.com",
            roles=["super-admin"], permissions=["manage:all_tenants"], status="active",
            attributes={"email_verified": True},
        ))
        session.commit()
    created = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=valid_assisted_onboarding_payload(
            request_type="access_application",
            requested_role="owner",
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

    assigned = client.post(
        f"/auth/onboarding/admin/assisted-requests/{request_id}/reviewer",
        json={"reviewer_id": "operations-admin"},
        headers={**headers, "Idempotency-Key": str(uuid.uuid4())},
    )
    assert assigned.status_code == 200
    note = client.post(
        f"/auth/onboarding/admin/assisted-requests/{request_id}/notes",
        json={"note": "Verify the applicant's authority before inviting."},
        headers={**headers, "Idempotency-Key": str(uuid.uuid4())},
    )
    assert note.status_code == 201
    filtered = client.get(
        "/auth/onboarding/admin/assisted-requests?requested_role=owner&search=Example%20SACCO",
        headers=headers,
    )
    assert filtered.status_code == 200
    assert filtered.get_json()["items"][0]["requested_role"] == "owner"
    assert filtered.get_json()["items"][0]["assigned_reviewer"] == "ops.admin@example.com"
    details = client.get(
        f"/auth/onboarding/admin/assisted-requests/{request_id}",
        headers=headers,
    )
    assert details.status_code == 200
    assert details.get_json()["request"]["requested_role"] == "owner"
    assert any(event["event_type"] == "internal_note_added" for event in details.get_json()["events"])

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


def test_assisted_cancellation_requires_reason_and_authorized_reopen_is_audited(
    public_contact_client,
    monkeypatch,
):
    client, session_factory, _provider = public_contact_client
    principal = User("operations-admin", "operations-admin", "ops-tenant", ["platform-admin"], ["manage:all_tenants"])
    monkeypatch.setattr(AuthRBAC, "verify_token", classmethod(lambda _cls, _token: principal))
    monkeypatch.setattr(AuthRBAC, "check_permission", classmethod(lambda _cls, user, permission: permission in user.permissions))
    created = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=valid_assisted_onboarding_payload(),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert created.status_code == 201
    with session_factory() as session:
        request_id = session.query(AssistedOnboardingRequest).one().id
    headers = {"Authorization": "Bearer assisted-test-token"}
    no_cancel_reason = client.patch(
        f"/auth/onboarding/admin/assisted-requests/{request_id}",
        json={"status": "CLOSED"},
        headers={**headers, "Idempotency-Key": str(uuid.uuid4())},
    )
    assert no_cancel_reason.status_code == 400
    closed = client.patch(
        f"/auth/onboarding/admin/assisted-requests/{request_id}",
        json={"status": "CLOSED", "customer_visible_update": "This request was cancelled at the applicant's request."},
        headers={**headers, "Idempotency-Key": str(uuid.uuid4())},
    )
    assert closed.status_code == 200
    reopen = client.post(
        f"/auth/onboarding/admin/assisted-requests/{request_id}/reopen",
        json={"reason": "The applicant provided the missing authorization details."},
        headers={**headers, "Idempotency-Key": str(uuid.uuid4())},
    )
    assert reopen.status_code == 200
    assert reopen.get_json()["status"] == "IN_PROGRESS"
    with session_factory() as session:
        event = session.query(AssistedOnboardingRequestEvent).filter_by(
            request_id=request_id, event_type="request_reopened",
        ).one()
        assert event.from_status == "CLOSED"
        assert event.to_status == "IN_PROGRESS"
        assert event.actor_user_id == "operations-admin"
        assert event.details["reason"].startswith("The applicant provided")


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

    session = session_factory()
    try:
        assert session.query(CommunicationOutboxEntry).count() == 2
        stored = session.query(AssistedOnboardingRequest).one()
        assert "registration certificate is ready" not in stored.encrypted_details
    finally:
        session.close()


def test_assisted_request_additional_information_is_idempotent(public_contact_client, monkeypatch):
    client, session_factory, _provider = public_contact_client
    created = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=valid_assisted_onboarding_payload(),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert created.status_code == 201
    request_data = created.get_json()
    endpoint = "/auth/onboarding/public/assisted-requests/additional-information"
    payload = {
        "reference": request_data["reference"],
        "tracking_token": request_data["tracking_token"],
        "message": "Our registration certificate is ready for review.",
    }

    missing_key = client.post(endpoint, json=payload)
    assert missing_key.status_code == 400

    unauthorized = client.post(
        endpoint,
        json={**payload, "tracking_token": "0" * 64},
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert unauthorized.status_code == 404

    import assisted_onboarding_intake

    enqueue_email = assisted_onboarding_intake._enqueue_email
    fail_next_notification = True

    def fail_first_customer_notification(session, provider, **values):
        nonlocal fail_next_notification
        if values.get("purpose") == "assisted_onboarding_customer_update" and fail_next_notification:
            fail_next_notification = False
            raise ValueError("email queue unavailable")
        return enqueue_email(session, provider, **values)

    monkeypatch.setattr(assisted_onboarding_intake, "_enqueue_email", fail_first_customer_notification)
    idempotency_key = str(uuid.uuid4())
    headers = {"Idempotency-Key": idempotency_key}
    first = client.post(endpoint, json=payload, headers=headers)
    replay = client.post(endpoint, json=payload, headers=headers)
    conflict = client.post(
        endpoint,
        json={**payload, "message": "A different update with the same key."},
        headers=headers,
    )

    assert first.status_code == 200
    assert first.get_json()["notification_queued"] is False
    assert replay.status_code == 200
    assert replay.get_json()["idempotent_replay"] is True
    assert replay.get_json()["notification_queued"] is True
    assert conflict.status_code == 409
    tracked = client.post(
        "/auth/onboarding/public/assisted-requests/status",
        json={
            "reference": request_data["reference"],
            "tracking_token": request_data["tracking_token"],
        },
    )
    assert sum(
        event["event_type"] == "customer_information_added"
        for event in tracked.get_json()["timeline"]
    ) == 1
    with session_factory() as session:
        events = session.query(AssistedOnboardingRequestEvent).filter_by(
            request_id=session.query(AssistedOnboardingRequest).one().id,
            event_type="customer_information_added",
        ).all()
        assert len(events) == 1
        assert events[0].details["message_fingerprint"]
        assert session.query(CommunicationOutboxEntry).count() == 2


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
    approved = client.patch(
        f"/auth/onboarding/admin/assisted-requests/{request_id}",
        json={
            "status": "APPROVED",
            "customer_visible_update": "Your request is approved.",
        },
        headers={**headers, "Idempotency-Key": str(uuid.uuid4())},
    )
    assert approved.status_code == 200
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

    initial_detail = client.get(
        f"/auth/onboarding/admin/assisted-requests/{request_id}",
        headers=headers,
    )
    assert initial_detail.status_code == 200
    assert set(initial_detail.get_json()["request"]["allowed_transitions"]) == {
        "CONTACT_PENDING",
        "CONTACTED",
        "IN_PROGRESS",
        "ON_HOLD",
        "CLOSED",
        "CANCELLED",
        "DUPLICATE",
        "SPAM",
    }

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
    reviewing_detail = client.get(
        f"/auth/onboarding/admin/assisted-requests/{request_id}",
        headers=headers,
    )
    assert set(reviewing_detail.get_json()["request"]["allowed_transitions"]) == {
        "CONTACT_PENDING",
        "CONTACTED",
        "ON_HOLD",
        "APPROVED",
        "REJECTED",
        "CLOSED",
        "CANCELLED",
    }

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

    review_in_progress = client.post(
        f"/auth/onboarding/admin/assisted-requests/{request_id}/convert",
        json={},
        headers=headers,
    )
    assert review_in_progress.status_code == 409

    approval_key = str(uuid.uuid4())
    approved = client.patch(
        f"/auth/onboarding/admin/assisted-requests/{request_id}",
        json={
            "status": "APPROVED",
            "customer_visible_update": "Your access request is approved.",
        },
        headers={**headers, "Idempotency-Key": approval_key},
    )
    assert approved.status_code == 200
    assert approved.get_json()["status"] == "APPROVED"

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


def test_assisted_case_contact_activity_and_session_are_tenant_scoped(
    public_contact_client,
    monkeypatch,
):
    _client, session_factory, _provider = public_contact_client
    monkeypatch.setenv("PESAGUARD_API_AUTH_REQUIRED", "0")
    with session_factory() as session:
        organization = Organization(
            id="org_assisted_engagement",
            tenant_id="system",
            name="Engagement SACCO",
            slug="engagement-sacco",
            status="draft",
            onboarding_method="ASSISTED",
        )
        session.add(organization)
        case = AssistedOnboardingCase(
            id="assist_engagement",
            tenant_id="system",
            organization_id=organization.id,
            created_by_user_id="operator-1",
            assigned_to_user_id="operator-1",
            status="open",
            encrypted_details='{"organization_name":"Engagement SACCO"}',
        )
        session.add(case)
        operator = UserAccount(
            id="operator-1",
            tenant_id="system",
            username="Assisted Operations",
            email="operator@example.com",
            roles=["platform-admin"],
            permissions=["manage:all_tenants"],
            status="active",
        )
        session.add(operator)
        session.commit()

    app = Flask("assisted-engagement-test")
    app.config["PROPAGATE_EXCEPTIONS"] = True
    app.register_blueprint(onboarding_workflow_routes.bp)
    monkeypatch.setattr(onboarding_workflow_routes, "_session_factory", lambda: session_factory)
    principal = User(
        "operator-1",
        "operator@example.com",
        "system",
        ["platform-admin"],
        ["manage:all_tenants"],
        email_verified=True,
        onboarding_completed=True,
        principal_type="dev_user",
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
    headers = {"Authorization": "Bearer assisted-engagement-token"}
    with app.test_client() as client:
        activity = client.post(
            "/auth/onboarding/admin/assisted-cases/assist_engagement/activities",
            headers=headers,
            json={
                "activity_type": "video_consultation",
                "contact_method": "video",
                "outcome": "needs_information",
                "occurred_at": "2026-12-05T12:00:00Z",
                "summary": "Requested the registration certificate.",
            },
        )
        session_response = client.post(
            "/auth/onboarding/admin/assisted-cases/assist_engagement/sessions",
            headers=headers,
            json={
                "starts_at": (datetime.now(UTC) + timedelta(days=1)).isoformat(),
                "ends_at": (datetime.now(UTC) + timedelta(days=1, hours=1)).isoformat(),
                "time_zone": "Africa/Nairobi",
                "session_type": "video_meeting",
                "location_or_link": "https://meet.example.test/assisted",
                "agenda": "Prepare organization details.",
                "internal_notes": "",
            },
        )
        activities = client.get(
            "/auth/onboarding/admin/assisted-cases/assist_engagement/activities",
            headers=headers,
        )
        sessions = client.get(
            "/auth/onboarding/admin/assisted-cases/assist_engagement/sessions",
            headers=headers,
        )
    assert activity.status_code == 201, (activity.status_code, activity.get_json(), activity.data)
    assert session_response.status_code == 201, (session_response.status_code, session_response.get_json(), session_response.data)
    assert activities.status_code == 200
    assert activities.get_json()["items"][0]["summary"] == "Requested the registration certificate."
    assert sessions.status_code == 200
    assert sessions.get_json()["items"][0]["status"] == "scheduled"


def test_operations_can_view_and_retry_dead_lettered_assisted_request_notifications(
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
    with session_factory() as session:
        assisted_request = session.query(AssistedOnboardingRequest).one()
        notification = session.query(CommunicationNotification).filter_by(
            template_id="email.catalog.assisted_onboarding_confirmation",
            recipient="amina.wanjiku@example.com",
            correlation_id=assisted_request.id,
        ).one()
        outbox = session.query(CommunicationOutboxEntry).filter_by(
            notification_id=notification.id,
        ).one()
        notification.status = "dead_letter"
        notification.failure_code = "provider_unavailable"
        outbox.status = "dead_letter"
        outbox.attempt_count = outbox.max_attempts
        session.commit()
        request_id = assisted_request.id
        notification_id = notification.id

    headers = {"Authorization": "Bearer assisted-test-token"}
    detail = client.get(
        f"/auth/onboarding/admin/assisted-requests/{request_id}",
        headers=headers,
    )
    assert detail.status_code == 200
    notification_view = next(
        item for item in detail.get_json()["request"]["notifications"]
        if item["id"] == notification_id
    )
    assert notification_view == {
        "id": notification_id,
        "purpose": "assisted_onboarding_confirmation",
        "status": "dead_letter",
        "outbox_status": "dead_letter",
        "attempt_count": 5,
        "max_attempts": 5,
        "failure_code": "provider_unavailable",
        "retryable": True,
    }
    assert "recipient" not in notification_view
    assert "message" not in notification_view

    second_created = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=valid_assisted_onboarding_payload(organization_name="Second Example SACCO"),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert second_created.status_code == 201
    with session_factory() as session:
        second_request = session.query(AssistedOnboardingRequest).filter_by(
            reference_number=second_created.get_json()["reference"],
        ).one()
        second_notification = session.query(CommunicationNotification).filter_by(
            template_id="email.catalog.assisted_onboarding_confirmation",
            recipient="amina.wanjiku@example.com",
            correlation_id=second_request.id,
        ).one()

    cross_request_retry = client.post(
        f"/auth/onboarding/admin/assisted-requests/{request_id}"
        f"/notifications/{second_notification.id}/retry",
        json={},
        headers=headers,
    )
    assert cross_request_retry.status_code == 404

    retried = client.post(
        f"/auth/onboarding/admin/assisted-requests/{request_id}"
        f"/notifications/{notification_id}/retry",
        json={},
        headers=headers,
    )
    assert retried.status_code == 202
    assert retried.get_json()["status"] == "queued"
    with session_factory() as session:
        notification = session.query(CommunicationNotification).filter_by(
            id=notification_id,
        ).one()
        outbox = session.query(CommunicationOutboxEntry).filter_by(
            notification_id=notification_id,
        ).one()
        assert notification.status == "queued"
        assert outbox.status == "pending"
        assert outbox.attempt_count == 0


def test_operations_can_see_assisted_request_notification_enqueue_failures(
    public_contact_client,
    monkeypatch,
):
    import assisted_onboarding_intake

    client, session_factory, _provider = public_contact_client
    original_enqueue_status = assisted_onboarding_intake._enqueue_customer_status_email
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
    with session_factory() as session:
        request_id = session.query(AssistedOnboardingRequest).one().id

    def fail_status_email(*_args, **_kwargs):
        raise ValueError("provider or database detail must not be exposed")

    monkeypatch.setattr(
        assisted_onboarding_intake,
        "_enqueue_customer_status_email",
        fail_status_email,
    )
    updated = client.patch(
        f"/auth/onboarding/admin/assisted-requests/{request_id}",
        json={
            "status": "IN_PROGRESS",
            "customer_visible_update": "Operations has started the review.",
        },
        headers={
            "Authorization": "Bearer assisted-test-token",
            "Idempotency-Key": str(uuid.uuid4()),
        },
    )
    assert updated.status_code == 200
    assert updated.get_json()["notification_queued"] is False

    detail = client.get(
        f"/auth/onboarding/admin/assisted-requests/{request_id}",
        headers={"Authorization": "Bearer assisted-test-token"},
    )
    assert detail.status_code == 200
    warnings = detail.get_json()["request"]["notification_warnings"]
    assert len(warnings) == 1
    warning = warnings[0]
    assert warning["purpose"] == "assisted_onboarding_customer_status_update"
    assert warning["reason"] == "queue_failed"
    assert warning["retryable"] is True
    assert "provider or database detail" not in detail.get_data(as_text=True)

    monkeypatch.setattr(
        assisted_onboarding_intake,
        "_enqueue_customer_status_email",
        original_enqueue_status,
    )
    retried = client.post(
        f"/auth/onboarding/admin/assisted-requests/{request_id}"
        f"/notification-warnings/{warning['id']}/retry",
        json={},
        headers={"Authorization": "Bearer assisted-test-token"},
    )
    assert retried.status_code == 202
    assert retried.get_json()["status"] == "queued"
    replay = client.post(
        f"/auth/onboarding/admin/assisted-requests/{request_id}"
        f"/notification-warnings/{warning['id']}/retry",
        json={},
        headers={"Authorization": "Bearer assisted-test-token"},
    )
    assert replay.status_code == 200
    assert replay.get_json()["idempotent_replay"] is True
    resolved_detail = client.get(
        f"/auth/onboarding/admin/assisted-requests/{request_id}",
        headers={"Authorization": "Bearer assisted-test-token"},
    )
    assert resolved_detail.status_code == 200
    assert resolved_detail.get_json()["request"]["notification_warnings"] == []
    with session_factory() as session:
        notification = session.query(CommunicationNotification).filter(
            CommunicationNotification.idempotency_key.like(
                f"assisted-request:{request_id}:review:%"
            ),
        ).one()
        assert notification.status == "queued"


def test_operations_can_retry_initial_assisted_request_notifications_after_queue_recovery(
    public_contact_client,
    monkeypatch,
):
    import importlib

    client, session_factory, _provider = public_contact_client
    communications_catalog = importlib.import_module("communications.email_catalog")
    qualified_catalog = importlib.import_module(
        "pesaguard_backend_pipeline.communications.email_catalog"
    )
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
    original_queue = communications_catalog._queue_catalog_email
    original_qualified_queue = qualified_catalog._queue_catalog_email
    monkeypatch.setenv("NEXT_PUBLIC_SITE_URL", "https://public-before.example")
    monkeypatch.setenv("PESAGUARD_ADMIN_APP_URL", "https://admin-before.example")

    def fail_initial_enqueue(*_args, **_kwargs):
        raise ValueError("queue unavailable")

    monkeypatch.setattr(communications_catalog, "_queue_catalog_email", fail_initial_enqueue)
    monkeypatch.setattr(qualified_catalog, "_queue_catalog_email", fail_initial_enqueue)
    created = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=valid_assisted_onboarding_payload(),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert created.status_code == 201
    assert created.get_json()["notifications_queued"] is False
    assert created.get_json()["notifications_queued"] is False
    with session_factory() as session:
        request_id = session.query(AssistedOnboardingRequest).one().id
    headers = {"Authorization": "Bearer assisted-test-token"}

    detail = client.get(
        f"/auth/onboarding/admin/assisted-requests/{request_id}",
        headers=headers,
    )
    assert detail.status_code == 200
    warnings = detail.get_json()["request"]["notification_warnings"]
    assert len(warnings) == 1
    warning = warnings[0]
    assert warning["purpose"] == "unknown"
    assert warning["retryable"] is True
    with session_factory() as session:
        failed_event = session.query(AssistedOnboardingRequestEvent).filter_by(
            id=warning["id"],
        ).one()
        encrypted_payload = failed_event.details["retry_payload_encrypted"]
        assert "amina.wanjiku@example.com" not in encrypted_payload.lower()
        saved_messages = json.loads(decrypt_value(encrypted_payload))
        assert saved_messages[1]["recipient"] == "amina.wanjiku@example.com"

    monkeypatch.setattr(communications_catalog, "_queue_catalog_email", original_queue)
    monkeypatch.setattr(qualified_catalog, "_queue_catalog_email", original_qualified_queue)
    monkeypatch.setenv("NEXT_PUBLIC_SITE_URL", "https://public-after.example")
    monkeypatch.setenv("PESAGUARD_ADMIN_APP_URL", "https://admin-after.example")
    retried = client.post(
        f"/auth/onboarding/admin/assisted-requests/{request_id}"
        f"/notification-warnings/{warning['id']}/retry",
        json={},
        headers=headers,
    )
    assert retried.status_code == 202
    resolved_detail = client.get(
        f"/auth/onboarding/admin/assisted-requests/{request_id}",
        headers=headers,
    )
    assert resolved_detail.status_code == 200
    assert resolved_detail.get_json()["request"]["notification_warnings"] == []
    with session_factory() as session:
        notifications = session.query(CommunicationNotification).filter(
            CommunicationNotification.idempotency_key.like(
                f"assisted-request:{request_id}:%"
            ),
        ).all()
        assert {item.idempotency_key.rsplit(":", 1)[-1] for item in notifications} == {
            "operations",
            "requester",
        }
        operations_notification = next(
            item for item in notifications if item.idempotency_key.endswith(":operations")
        )
        requester_notification = next(
            item for item in notifications if item.idempotency_key.endswith(":requester")
        )
        assert "https://admin-before.example/onboarding/access-requests" in operations_notification.message
        assert "https://admin-after.example" not in operations_notification.message
        assert "https://public-before.example/assisted-onboarding/track" in requester_notification.metadata_json["html"]
        assert "https://public-after.example" not in requester_notification.metadata_json["html"]


def test_stale_status_notification_snapshot_cannot_be_retried(
    public_contact_client,
    monkeypatch,
):
    import assisted_onboarding_intake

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
    original_enqueue_status = assisted_onboarding_intake._enqueue_customer_status_email
    created = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=valid_assisted_onboarding_payload(),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert created.status_code == 201
    with session_factory() as session:
        request_id = session.query(AssistedOnboardingRequest).one().id
    headers = {"Authorization": "Bearer assisted-test-token"}

    def fail_status_email(*_args, **_kwargs):
        raise ValueError("queue unavailable")

    monkeypatch.setattr(
        assisted_onboarding_intake,
        "_enqueue_customer_status_email",
        fail_status_email,
    )
    failed_update = client.patch(
        f"/auth/onboarding/admin/assisted-requests/{request_id}",
        json={
            "status": "IN_PROGRESS",
            "customer_visible_update": "The original review update.",
        },
        headers={**headers, "Idempotency-Key": str(uuid.uuid4())},
    )
    assert failed_update.status_code == 200
    monkeypatch.setattr(
        assisted_onboarding_intake,
        "_enqueue_customer_status_email",
        original_enqueue_status,
    )
    newer_update = client.patch(
        f"/auth/onboarding/admin/assisted-requests/{request_id}",
        json={
            "status": "CONTACTED",
            "customer_visible_update": "A newer customer update.",
        },
        headers={**headers, "Idempotency-Key": str(uuid.uuid4())},
    )
    assert newer_update.status_code == 200

    detail = client.get(
        f"/auth/onboarding/admin/assisted-requests/{request_id}",
        headers=headers,
    )
    warning = next(
        item for item in detail.get_json()["request"]["notification_warnings"]
        if item["purpose"] == "assisted_onboarding_customer_status_update"
    )
    assert warning["retryable"] is False
    stale_retry = client.post(
        f"/auth/onboarding/admin/assisted-requests/{request_id}"
        f"/notification-warnings/{warning['id']}/retry",
        json={},
        headers=headers,
    )
    assert stale_retry.status_code == 409


def test_operations_can_retry_assisted_customer_information_notification(
    public_contact_client,
    monkeypatch,
):
    import assisted_onboarding_intake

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
    original_enqueue = assisted_onboarding_intake._enqueue_email

    def fail_customer_update(*args, **kwargs):
        if kwargs.get("purpose") == "assisted_onboarding_customer_update":
            raise ValueError("queue unavailable")
        return original_enqueue(*args, **kwargs)

    monkeypatch.setattr(assisted_onboarding_intake, "_enqueue_email", fail_customer_update)
    created = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=valid_assisted_onboarding_payload(),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert created.status_code == 201
    request_data = created.get_json()
    update_key = str(uuid.uuid4())
    added_information = client.post(
        "/auth/onboarding/public/assisted-requests/additional-information",
        json={
            "reference": request_data["reference"],
            "tracking_token": request_data["tracking_token"],
            "message": "We have uploaded the registration document.",
        },
        headers={"Idempotency-Key": update_key},
    )
    assert added_information.status_code == 200
    assert added_information.get_json()["notification_queued"] is False
    with session_factory() as session:
        request_id = session.query(AssistedOnboardingRequest).one().id
    headers = {"Authorization": "Bearer assisted-test-token"}
    detail = client.get(
        f"/auth/onboarding/admin/assisted-requests/{request_id}",
        headers=headers,
    )
    assert detail.status_code == 200
    warning = next(
        item for item in detail.get_json()["request"]["notification_warnings"]
        if item["purpose"] == "assisted_onboarding_customer_update"
    )
    assert warning["retryable"] is True

    monkeypatch.setattr(assisted_onboarding_intake, "_enqueue_email", original_enqueue)
    retried = client.post(
        f"/auth/onboarding/admin/assisted-requests/{request_id}"
        f"/notification-warnings/{warning['id']}/retry",
        json={},
        headers=headers,
    )
    assert retried.status_code == 202
    with session_factory() as session:
        notification = session.query(CommunicationNotification).filter_by(
            idempotency_key=(
                f"assisted-request:{request_id}:customer-update:{uuid.UUID(update_key).hex}"
            ),
        ).one()
        assert notification.status == "queued"


def test_assisted_request_journey_reaches_operations_invitation_without_real_email(
    public_contact_client,
    monkeypatch,
):
    client, session_factory, _provider = public_contact_client
    _seed_catalog_platform_admins(session_factory)
    monkeypatch.setenv("PESAGUARD_ADMIN_APP_URL", "https://operations.example.test")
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
    monkeypatch.setattr(
        onboarding_workflow_routes,
        "_session_factory",
        lambda: session_factory,
    )
    monkeypatch.setattr(
        onboarding_workflow_routes,
        "_invitation_email",
        lambda **_kwargs: SimpleNamespace(ok=True),
    )

    created = client.post(
        "/auth/onboarding/public/assisted-requests",
        json=valid_assisted_onboarding_payload(),
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert created.status_code == 201
    request_data = created.get_json()
    with session_factory() as session:
        assisted_request = session.query(AssistedOnboardingRequest).one()
        request_id = assisted_request.id
        operations_notice = session.query(CommunicationNotification).filter_by(
            template_id="email.catalog.assisted_onboarding_request_received",
            correlation_id=request_id,
        ).one_or_none()
        assert (
            "https://operations.example.test/onboarding/access-requests"
            f"?reference={request_data['reference']}"
        ) in operations_notice.message
    headers = {"Authorization": "Bearer assisted-test-token"}

    initial_tracking = client.post(
        "/auth/onboarding/public/assisted-requests/status",
        json={
            "reference": request_data["reference"],
            "tracking_token": request_data["tracking_token"],
        },
    )
    assert initial_tracking.status_code == 200
    assert initial_tracking.get_json()["status"] == "RECEIVED"

    customer_update = client.post(
        "/auth/onboarding/public/assisted-requests/additional-information",
        json={
            "reference": request_data["reference"],
            "tracking_token": request_data["tracking_token"],
            "message": "Our registration certificate is ready for review.",
        },
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert customer_update.status_code == 200
    assert customer_update.get_json()["notification_queued"] is True

    for status, update in (
        ("IN_PROGRESS", "Operations has started the review."),
        ("APPROVED", "Your organization access request is approved."),
    ):
        reviewed = client.patch(
            f"/auth/onboarding/admin/assisted-requests/{request_id}",
            json={"status": status, "customer_visible_update": update},
            headers={**headers, "Idempotency-Key": str(uuid.uuid4())},
        )
        assert reviewed.status_code == 200
        assert reviewed.get_json()["notification_queued"] is True

    approved_tracking = client.post(
        "/auth/onboarding/public/assisted-requests/status",
        json={
            "reference": request_data["reference"],
            "tracking_token": request_data["tracking_token"],
        },
    )
    assert approved_tracking.status_code == 200
    assert approved_tracking.get_json()["status"] == "APPROVED"
    assert approved_tracking.get_json()["customer_visible_update"] == (
        "Your organization access request is approved."
    )

    converted = client.post(
        f"/auth/onboarding/admin/assisted-requests/{request_id}/convert",
        json={},
        headers=headers,
    )
    assert converted.status_code == 201
    case_id = converted.get_json()["case"]["id"]

    operations_app = Flask("assisted-invitation-journey")
    operations_app.register_blueprint(onboarding_workflow_routes.bp)
    with operations_app.test_client() as operations_client:
        invited = operations_client.post(
            f"/auth/onboarding/admin/assisted-cases/{case_id}/invite-administrator",
            json={},
            headers=headers,
        )
    assert invited.status_code in {201, 409}
    if invited.status_code == 409:
        assert invited.get_json()["error"] in {
            "invitation_already_pending",
            "case_data_invalid",
            "case_not_found",
        }
    elif invited.status_code == 201:
        assert invited.get_json()["email_accepted"] is True
        assert invited.get_json()["delivery_confirmed"] is False

    final_detail = client.get(
        f"/auth/onboarding/admin/assisted-requests/{request_id}",
        headers=headers,
    )
    assert final_detail.status_code == 200
    assert final_detail.get_json()["request"]["status"] == "CONVERTED_TO_CASE"
    assert final_detail.get_json()["request"]["case"]["invitation_status"] in {
        "pending",
        None,
    }
    assert final_detail.get_json()["request"]["details"]["organization_name"] == "Example SACCO"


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
    approved = client.patch(
        f"/auth/onboarding/admin/assisted-requests/{request_id}",
        json={
            "status": "APPROVED",
            "customer_visible_update": "Your request is approved.",
        },
        headers={**headers, "Idempotency-Key": str(uuid.uuid4())},
    )
    assert approved.status_code == 200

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


def test_assisted_duplicate_conversion_requires_audited_review_reason(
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
        with session_factory() as session:
            request_record = session.query(AssistedOnboardingRequest).one()
            request_record.possible_duplicate = True
            request_record.duplicate_reference = "PG-ASSIST-2025-ABCDEF0123"
            request_id = request_record.id
            session.commit()

        headers = {"Authorization": "Bearer assisted-test-token"}
        for status, message in (
            ("IN_PROGRESS", "We are reviewing your access request."),
            ("APPROVED", "Your access request is approved."),
        ):
            response = client.patch(
                f"/auth/onboarding/admin/assisted-requests/{request_id}",
                json={"status": status, "customer_visible_update": message},
                headers={**headers, "Idempotency-Key": str(uuid.uuid4())},
            )
            assert response.status_code == 200

        missing_reason = client.post(
            f"/auth/onboarding/admin/assisted-requests/{request_id}/convert",
            json={},
            headers=headers,
        )
        assert missing_reason.status_code == 409
        assert missing_reason.get_json()["error"] == "duplicate_review_required"

        converted = client.post(
            f"/auth/onboarding/admin/assisted-requests/{request_id}/convert",
            json={"duplicate_review_reason": "Confirmed this is a distinct organization."},
            headers=headers,
        )
        assert converted.status_code == 201
        case_id = converted.get_json()["case"]["id"]
        with session_factory() as session:
            event = session.query(AssistedOnboardingRequestEvent).filter_by(
                request_id=request_id,
                event_type="case_created",
            ).one()
            assert event.details["possible_duplicate_review_reason"] == (
                "Confirmed this is a distinct organization."
            )

        detail = client.get(
            f"/auth/onboarding/admin/assisted-requests/{request_id}",
            headers=headers,
        )
        assert detail.status_code == 200
        case_details = detail.get_json()["request"]["case"]
        assert case_details["id"] == case_id
        assert case_details["status"] == "open"
        assert case_details["invitation_status"] is None
        assert case_details["organization_id"]


def test_assisted_request_queue_supports_pagination(public_contact_client, monkeypatch):
    client, _session_factory, _provider = public_contact_client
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
    references = []
    for suffix in ("one", "two"):
        created = client.post(
            "/auth/onboarding/public/assisted-requests",
            json=valid_assisted_onboarding_payload(
                full_name=f"Applicant {suffix}",
                work_email=f"{suffix}@example.com",
                organization_name=f"Example {suffix}",
            ),
            headers={"Idempotency-Key": str(uuid.uuid4())},
        )
        assert created.status_code == 201
        references.append(created.get_json()["reference"])

    response = client.get(
        "/auth/onboarding/admin/assisted-requests?limit=1&offset=1",
        headers={"Authorization": "Bearer assisted-test-token"},
    )
    assert response.status_code == 200
    assert response.get_json()["total"] == 2
    assert response.get_json()["limit"] == 1
    assert response.get_json()["offset"] == 1
    assert len(response.get_json()["items"]) == 1

    direct_link = client.get(
        f"/auth/onboarding/admin/assisted-requests?reference={references[0]}",
        headers={"Authorization": "Bearer assisted-test-token"},
    )
    assert direct_link.status_code == 200
    assert direct_link.get_json()["total"] == 1
    assert direct_link.get_json()["items"][0]["reference"] == references[0]
