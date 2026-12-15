"""Verify lifecycle transitions choose the correct customer email once."""

from uuid import uuid4

import pytest
from flask import g

from app_4_advanced_features import SessionLocal, app
from auth_rbac import User
from models import (
    OnboardingSubmission,
    OnboardingVerificationRequest,
    Organization,
    OrganizationApproval,
    UserAccount,
)
from pesaguard_backend_pipeline import onboarding_workflow_routes as routes


@pytest.fixture
def email_events(monkeypatch):
    events = []

    def enqueue(session, **event):
        # No mail transport is contacted by these route tests.
        assert session.in_transaction()
        events.append(event)
        return True

    monkeypatch.setattr(routes, "enqueue_onboarding_event_email", enqueue)
    return events


def _setup_application(*, verified=False):
    suffix = uuid4().hex[:12]
    tenant_id = f"event-tenant-{suffix}"
    organization_id = f"event-org-{suffix}"
    user_id = f"event-user-{suffix}"
    submission_id = f"event-submission-{suffix}"
    workflow_id = f"event-workflow-{suffix}"
    reference = f"PG-{suffix.upper()}"
    with SessionLocal() as session:
        session.add(Organization(
            id=organization_id,
            tenant_id=tenant_id,
            name="Lifecycle Test Organization",
            slug=f"event-{suffix}",
            owner_user_id=user_id,
            onboarding_method="SELF_SERVICE",
            status="pending_verification",
            settings={},
        ))
        session.add(UserAccount(
            id=user_id,
            tenant_id=tenant_id,
            username=user_id,
            email=f"{user_id}@example.com",
            attributes={
                "email_verified": True,
                "organization_id": organization_id,
                "organization_verification": {"status": "verified" if verified else "review_required"},
            },
        ))
        session.add(OrganizationApproval(
            id=workflow_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            request_type="onboarding_submission",
            requested_by=user_id,
            status="pending",
        ))
        session.add(OnboardingSubmission(
            id=submission_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            requested_by_user_id=user_id,
            application_reference=reference,
            onboarding_method="SELF_SERVICE",
            application_status="SUBMITTED",
            current_step="review",
            organization_verification_status="VERIFIED" if verified else "SUBMITTED",
            activation_workflow_id=workflow_id,
            idempotency_key=f"submission-{suffix}",
            status="submitted",
        ))
        session.commit()
    return tenant_id, organization_id, user_id, submission_id, reference


def _post(endpoint, path_parameter, *, payload=None, actor=None):
    if actor is None:
        actor = User(
            user_id="platform-email-reviewer",
            username="platform-email-reviewer",
            tenant_id="platform-system",
            roles=["platform-admin"],
            permissions=["manage:all_tenants"],
        )
    with app.test_request_context(
        "/auth/onboarding/testing-email-event",
        method="POST",
        json=payload,
    ):
        g.user = actor
        response, status = endpoint.__wrapped__(path_parameter)
        return response.get_json(), status


def _review(reference, decision, **extra):
    return _post(
        routes.review_onboarding_application,
        reference,
        payload={
            "decision": decision,
            "reason": "Customer reason is available in the app.",
            "internal_reason": "Internal-only deliberation.",
            **extra,
        },
    )


def _assert_scope(event, scope):
    tenant_id, organization_id, user_id, _submission_id, reference = scope
    assert event["tenant_id"] == tenant_id
    assert event["organization_id"] == organization_id
    assert event["user_id"] == user_id
    assert event["application_reference"] == reference
    assert set(event) == {
        "tenant_id", "organization_id", "user_id", "application_reference", "event_type", "event_key",
    }
    assert "Internal-only" not in str(event)
    assert "Customer reason" not in str(event)


@pytest.mark.parametrize(("decision", "expected_event"), [
    ("start_review", "application_under_review"),
    ("approve", "application_approved"),
    ("reject", "application_rejected"),
    ("request_verification", "application_further_verification_required"),
])
def test_customer_review_email_events_are_scoped(email_events, decision, expected_event):
    scope = _setup_application()
    body, status = _review(scope[-1], decision)
    assert status == 200, body
    assert [event["event_type"] for event in email_events] == [expected_event]
    _assert_scope(email_events[0], scope)


def test_representative_only_request_does_not_email_applicant(email_events):
    scope = _setup_application()
    representative_request = {
        "section": "documents",
        "requested_information": "Private staff preparation instruction.",
        "responsible_party": "representative",
    }
    body, status = _review(scope[-1], "request_information", information_requests=[representative_request])
    assert status == 200, body
    assert email_events == []

    applicant_request = {
        "section": "documents",
        "requested_information": "An application file needs attention.",
        "responsible_party": "applicant",
    }
    for _ in range(2):
        body, status = _review(scope[-1], "request_information", information_requests=[applicant_request])
        assert status == 200, body
    assert [event["event_type"] for event in email_events] == ["application_action_required"] * 2
    assert len({event["event_key"] for event in email_events}) == 1
    _assert_scope(email_events[0], scope)


@pytest.mark.parametrize(("decision", "expected_event"), [
    ("satisfied", "further_verification_accepted"),
    ("rejected", "further_verification_not_accepted"),
])
def test_further_verification_only_emails_final_customer_update(email_events, decision, expected_event):
    scope = _setup_application()
    body, status = _review(scope[-1], "request_verification")
    assert status == 200, body
    with SessionLocal() as session:
        verification_id = session.query(OnboardingVerificationRequest.id).filter_by(
            submission_id=scope[-2], tenant_id=scope[0],
        ).one()[0]

    email_events.clear()
    body, status = _post(
        routes.review_verification_request, verification_id,
        payload={"decision": "under_review", "reason": "Evidence is being reviewed."},
    )
    assert status == 200, body
    assert email_events == []
    body, status = _post(
        routes.review_verification_request, verification_id,
        payload={"decision": decision, "reason": "Review result is in the portal."},
    )
    assert status == 200, body
    _assert_scope(email_events[0], scope)
    assert [event["event_type"] for event in email_events] == [expected_event]


def test_approval_that_activates_immediately_queues_activation_only(email_events):
    scope = _setup_application(verified=True)
    body, status = _review(scope[-1], "approve")
    assert status == 200, body
    assert body["status"] == "ACTIVE"
    assert body["provisioning_status"] == "ACTIVE"
    assert [event["event_type"] for event in email_events] == ["workspace_activated"]
    _assert_scope(email_events[0], scope)


def test_provisioning_failure_queues_once_and_recovery_queues_activation(email_events):
    scope = _setup_application()
    tenant_id, organization_id, user_id, submission_id, reference = scope
    body, status = _review(reference, "approve")
    assert status == 200, body
    email_events.clear()

    for _ in range(2):
        body, status = _post(routes.retry_onboarding_provisioning, organization_id)
        assert status == 409, body
        assert body["application_status"] == "PROVISIONING_FAILED"
    assert [event["event_type"] for event in email_events] == ["provisioning_failed"]
    _assert_scope(email_events[0], scope)

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).one()
        account.attributes = {**account.attributes, "organization_verification": {"status": "verified"}}
        submission = session.query(OnboardingSubmission).filter_by(id=submission_id, tenant_id=tenant_id).one()
        submission.organization_verification_status = "VERIFIED"
        session.commit()
    body, status = _post(routes.retry_onboarding_provisioning, organization_id)
    assert status == 200, body
    assert body["application_status"] == "ACTIVE"
    assert [event["event_type"] for event in email_events] == ["provisioning_failed", "workspace_activated"]
    _assert_scope(email_events[1], scope)


def test_withdrawal_queues_customer_confirmation_only_after_valid_transition(email_events):
    scope = _setup_application()
    tenant_id, _organization_id, user_id, _submission_id, reference = scope
    actor = User(user_id=user_id, username=user_id, tenant_id=tenant_id, roles=[], permissions=[])
    foreign = User(user_id=user_id, username=user_id, tenant_id="other-tenant", roles=[], permissions=[])
    body, status = _post(routes.withdraw_self_service_application, reference, actor=foreign)
    assert status == 404, body
    assert email_events == []
    body, status = _post(routes.withdraw_self_service_application, reference, actor=actor)
    assert status == 200, body
    assert body["status"] == "WITHDRAWN"
    body, status = _post(routes.withdraw_self_service_application, reference, actor=actor)
    assert status == 409, body
    assert [event["event_type"] for event in email_events] == ["application_withdrawn"]
    _assert_scope(email_events[0], scope)


def test_real_review_route_persists_outbox_atomically_without_sending():
    from pesaguard_backend_pipeline.communications.models import (
        CommunicationNotification,
        CommunicationOutboxEntry,
    )

    for verified, expected_template in (
        (False, "onboarding.application_approved"),
        (True, "onboarding.workspace_activated"),
    ):
        tenant_id, _organization_id, user_id, _submission_id, reference = _setup_application(verified=verified)
        body, status = _review(reference, "approve")
        assert status == 200, body
        with SessionLocal() as session:
            notification = session.query(CommunicationNotification).filter_by(tenant_id=tenant_id).one()
            assert notification.template_id == expected_template
            assert notification.recipient == f"{user_id}@example.com"
            assert notification.status == "queued"
            outbox = session.query(CommunicationOutboxEntry).filter_by(tenant_id=tenant_id).one()
            assert outbox.notification_id == notification.id
