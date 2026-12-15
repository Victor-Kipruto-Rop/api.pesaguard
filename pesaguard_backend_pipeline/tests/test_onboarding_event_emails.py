from __future__ import annotations

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from pesaguard_backend_pipeline.communications.mailer import MailResult, sender_address
from pesaguard_backend_pipeline.communications.models import CommunicationNotification, CommunicationOutboxEntry
from pesaguard_backend_pipeline.communications.onboarding_events import enqueue_onboarding_event_email
from pesaguard_backend_pipeline.communications.worker import process_outbox_once
from pesaguard_backend_pipeline.models import Base, OnboardingSubmission, Organization, OrganizationMembership, UserAccount


@pytest.fixture
def applicant_session():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        session.add(UserAccount(
            id="owner", tenant_id="tenant-a", username="owner",
            email="owner@example.test", attributes={"email_verified": True},
        ))
        session.add(Organization(
            id="org-a", tenant_id="tenant-a", name="<North & Partners>",
            slug="north-and-partners", owner_user_id="owner", status="pending_verification",
        ))
        session.flush()
        session.add(OnboardingSubmission(
            id="app-a", tenant_id="tenant-a", organization_id="org-a",
            requested_by_user_id="owner", application_reference="PG-20261215-ABCD",
            application_status="SUBMITTED", status="submitted",
            idempotency_key="application-key", activation_workflow_id="approval-a",
            customer_status_explanation="INTERNAL REASON MUST NOT BE EMAILED",
        ))
        session.commit()
        yield session
    engine.dispose()


def _queue(session, event_type, **overrides):
    payload = dict(
        tenant_id="tenant-a", user_id="owner", organization_id="org-a",
        application_reference="PG-20261215-ABCD", event_type=event_type,
        event_key="event-1",
    )
    payload.update(overrides)
    return enqueue_onboarding_event_email(session, **payload)


@pytest.mark.parametrize(("event_type", "status", "cta"), [
    ("application_under_review", "UNDER_REVIEW", "Track application progress"),
    ("application_approved", "APPROVED", "Check workspace status"),
    ("application_rejected", "REJECTED", "View application decision"),
    ("application_action_required", "ACTION_REQUIRED", "Review requested updates"),
    ("application_further_verification_required", "ACTION_REQUIRED", "View verification requirements"),
    ("further_verification_accepted", "UNDER_REVIEW", "Check application status"),
    ("further_verification_not_accepted", "ACTION_REQUIRED", "View verification feedback"),
    ("application_withdrawn", "WITHDRAWN", "View application status"),
    ("provisioning_failed", "PROVISIONING_FAILED", "Check workspace status"),
])
def test_application_event_email_is_safe_status_scoped_and_idempotent(
    applicant_session, monkeypatch, event_type, status, cta,
):
    session = applicant_session
    monkeypatch.setenv("PESAGUARD_APP_URL", "https://untrusted.example@unsafe.example")
    assert not _queue(session, event_type), "must wait for the event's persisted lifecycle state"
    session.get(OnboardingSubmission, "app-a").application_status = status
    assert _queue(session, event_type)
    assert _queue(session, event_type)
    notification = session.query(CommunicationNotification).one()
    assert notification.recipient == "owner@example.test"
    assert notification.tenant_id == "tenant-a"
    assert notification.metadata_json["purpose"] == "ONBOARDING_APPLICATION_UPDATED"
    assert "onboarding@" in sender_address(notification.metadata_json["purpose"])
    assert notification.template_id == f"onboarding.{event_type}"
    assert notification.status == "queued"
    assert session.query(CommunicationOutboxEntry).count() == 1
    markup = notification.metadata_json["html"]
    assert cta in markup
    assert "https://app.pesaguard.co.ke/applications/PG-20261215-ABCD" in markup
    assert "unsafe.example" not in markup
    assert "&lt;North &amp; Partners&gt;" in markup
    assert "INTERNAL REASON" not in markup
    assert "/dashboard" not in markup
    # Outbox creation is atomic with the state change.
    session.rollback()
    assert session.query(CommunicationNotification).count() == 0
    assert session.query(CommunicationOutboxEntry).count() == 0


def test_email_never_crosses_tenants_or_targets_an_unverified_recipient(applicant_session):
    session = applicant_session
    session.get(OnboardingSubmission, "app-a").application_status = "UNDER_REVIEW"
    assert not _queue(session, "application_under_review", tenant_id="tenant-b")
    assert not _queue(session, "application_under_review", user_id="unrelated-user")
    assert not _queue(session, "application_submitted")  # Own worker already sends receipts.
    account = session.get(UserAccount, "owner")
    account.attributes = {"email_verified": False}
    assert not _queue(session, "application_under_review")
    account.attributes = {"email_verified": True}
    account.email = "not an email address"
    assert not _queue(session, "application_under_review")
    assert not session.query(CommunicationNotification).first()


def test_activation_email_waits_for_real_workspace_and_reaches_outbox_worker(applicant_session, monkeypatch):
    from pesaguard_backend_pipeline.communications import mailer

    session = applicant_session
    sent = []

    def fake_send(**kwargs):
        sent.append(kwargs)
        return MailResult(ok=True, message_id="fake-resend-activation", provider="resend")

    monkeypatch.setattr(mailer, "send_transactional_email", fake_send)
    assert not _queue(session, "workspace_activated")
    submission = session.get(OnboardingSubmission, "app-a")
    submission.application_status = "ACTIVE"
    submission.provisioning_status = "ACTIVE"
    session.get(Organization, "org-a").status = "active"
    assert not _queue(session, "workspace_activated"), "an active owner membership is required"
    session.add(OrganizationMembership(
        id="membership-a", tenant_id="tenant-a", organization_id="org-a",
        user_id="owner", role="owner", active=True,
    ))
    assert _queue(session, "workspace_activated")
    assert not _queue(session, "application_approved"), "do not send both when activation is immediate"
    session.commit()
    assert sent == []
    assert process_outbox_once(session, worker_id="test-worker", publish_events=False) == 1
    assert len(sent) == 1
    assert sent[0]["to"] == "owner@example.test"
    assert sent[0]["template_type"] == "WORKSPACE_ACTIVATED"
    assert 'href="https://app.pesaguard.co.ke/dashboard"' in sent[0]["markup"]
    assert "Connect M-Pesa" in sent[0]["text"]
    assert "import" in sent[0]["text"].lower()
    assert session.query(CommunicationNotification).one().status == "accepted"
    assert session.query(CommunicationOutboxEntry).one().status == "completed"
    assert process_outbox_once(session, worker_id="test-worker", publish_events=False) == 0
