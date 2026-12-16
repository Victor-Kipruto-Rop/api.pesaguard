from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from pesaguard_backend_pipeline.communications.mailer import MailResult, sender_address
from pesaguard_backend_pipeline.communications.models import CommunicationNotification, CommunicationOutboxEntry
from pesaguard_backend_pipeline.communications.onboarding_events import enqueue_onboarding_event_email
from pesaguard_backend_pipeline.communications.worker import process_outbox_once
from pesaguard_backend_pipeline.models import (
    Base, OnboardingApplicationDecision, OnboardingSubmission, Organization, OrganizationMembership, UserAccount,
)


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
    assert "http://localhost:5173/applications/PG-20261215-ABCD" in markup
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


def _set_active_workspace(session, *, approved=True):
    submission = session.get(OnboardingSubmission, "app-a")
    submission.application_status = "ACTIVE"
    submission.provisioning_status = "ACTIVE"
    submission.organization_verification_status = "VERIFIED"
    session.get(Organization, "org-a").status = "active"
    session.add(OrganizationMembership(
        id="membership-a", tenant_id="tenant-a", organization_id="org-a",
        user_id="owner", role="owner", active=True,
    ))
    if approved:
        _review(session, "approve", "independent-reviewer", "initial")


def _review(session, decision, reviewer, marker):
    session.add(OnboardingApplicationDecision(
        id=f"decision-{marker}", tenant_id="tenant-a", organization_id="org-a",
        submission_id="app-a", decision=decision, reviewer_id=reviewer,
        customer_reason="Synthetic review decision",
        decided_at=datetime.now(timezone.utc) + timedelta(seconds=1 if marker == "latest" else 0),
    ))


def test_activation_email_waits_for_canonical_independent_approval(applicant_session):
    session = applicant_session
    _set_active_workspace(session, approved=False)
    assert not _queue(session, "workspace_activated")
    _review(session, "approve", "owner", "initial")
    assert not _queue(session, "workspace_activated")
    _review(session, "approve", "independent-reviewer", "latest")
    assert _queue(session, "workspace_activated")


def test_activation_email_waits_for_real_workspace_and_reaches_outbox_worker(applicant_session, monkeypatch):
    from pesaguard_backend_pipeline.communications import mailer

    session = applicant_session
    sent = []

    def fake_send(**kwargs):
        sent.append(kwargs)
        return MailResult(ok=True, message_id="fake-resend-activation", provider="resend")

    monkeypatch.setattr(mailer, "send_transactional_email", fake_send)
    assert not _queue(session, "workspace_activated")
    _set_active_workspace(session)
    assert _queue(session, "workspace_activated")
    assert not _queue(session, "application_approved"), "do not send both when activation is immediate"
    session.commit()
    assert sent == []
    assert process_outbox_once(session, worker_id="test-worker", publish_events=False) == 1
    assert len(sent) == 1
    assert sent[0]["to"] == "owner@example.test"
    assert sent[0]["template_type"] == "WORKSPACE_ACTIVATED"
    assert 'href="http://localhost:5173/dashboard"' in sent[0]["markup"]
    assert "http://localhost:5173/dashboard" in sent[0]["text"]
    assert "Connect M-Pesa" in sent[0]["text"]
    assert "import" in sent[0]["text"].lower()
    assert session.query(CommunicationNotification).one().status == "accepted"
    assert session.query(CommunicationOutboxEntry).one().status == "completed"
    assert process_outbox_once(session, worker_id="test-worker", publish_events=False) == 0


@pytest.mark.parametrize("change", ["suspension", "lost_membership", "changed_recipient", "unverified", "rejected", "new_application"])
def test_activation_cta_is_not_sent_after_it_becomes_obsolete(applicant_session, monkeypatch, change):
    from pesaguard_backend_pipeline.communications import mailer

    session = applicant_session
    _set_active_workspace(session)
    assert _queue(session, "workspace_activated")
    session.commit()

    if change == "suspension":
        session.get(Organization, "org-a").status = "suspended"
    elif change == "lost_membership":
        session.get(OrganizationMembership, "membership-a").active = False
    elif change == "changed_recipient":
        session.get(UserAccount, "owner").email = "new-owner@example.test"
    elif change == "unverified":
        session.get(UserAccount, "owner").attributes = {"email_verified": False}
    elif change == "rejected":
        _review(session, "reject", "independent-reviewer", "latest")
    else:
        session.add(OnboardingSubmission(
            id="new-submission", tenant_id="tenant-a", organization_id="org-a", requested_by_user_id="owner",
            application_reference="PG-20261216-LATER", application_status="SUBMITTED", status="submitted",
            idempotency_key="new-application-key", activation_workflow_id="approval-b",
            created_at=datetime.now(timezone.utc) + timedelta(seconds=1),
        ))
    session.commit()
    monkeypatch.setattr(mailer, "send_transactional_email", lambda **_kwargs: pytest.fail("stale activation mail"))
    assert process_outbox_once(session, worker_id="test-worker", publish_events=False) == 1
    assert session.query(CommunicationNotification).one().status == "cancelled"
    assert session.query(CommunicationOutboxEntry).one().status == "completed"
