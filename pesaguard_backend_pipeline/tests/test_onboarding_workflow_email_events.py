"""Verify lifecycle transitions choose the correct customer email once."""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from flask import g

from app_4_advanced_features import SessionLocal, app
from auth_rbac import User
from models import (
    OnboardingEvidenceDocument,
    OnboardingProvisioningJob,
    OnboardingProvisioningStep,
    OnboardingSubmission,
    OnboardingVerificationRequest,
    Organization,
    OrganizationApproval,
    UserAccount,
)
from pesaguard_backend_pipeline import onboarding_workflow_routes as routes
from workspace_activation_fixtures import record_approval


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


def _post(endpoint, path_parameter, *, payload=None, actor=None, method="POST", query_string=None):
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
        method=method,
        json=payload,
        query_string=query_string,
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
        routes.submit_application_verification, scope[-1],
        actor=_applicant(scope), payload={"verification_request_id": verification_id},
    )
    assert status == 202, body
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


def _applicant(scope):
    return User(user_id=scope[2], username=scope[2], tenant_id=scope[0], roles=[], permissions=[])


def _request_further(scope, requirements):
    body, status = _review(scope[-1], "request_verification", evidence_required=requirements)
    assert status == 200, body
    body, status = _post(
        routes.get_application_verification, scope[-1], method="GET", actor=_applicant(scope),
    )
    assert status == 200, body
    return body["verification_request_id"]


def _evidence(scope, kind, *, own=True, scoped=True, **changes):
    identifier = uuid4().hex[:16]
    values = dict(
        id=f"evidence-{identifier}",
        tenant_id=scope[0],
        organization_id=scope[1] if scoped else None,
        user_id=scope[2] if own else f"other-{identifier}",
        document_type=kind,
        file_name=f"{identifier}.pdf",
        content_type="application/pdf",
        size_bytes=123,
        content_sha256="b" * 64,
        encrypted_content="test-encrypted-evidence",
    )
    with SessionLocal() as session:
        session.add(OnboardingEvidenceDocument(**{**values, **changes}))
        session.commit()
    return values["id"]


def test_further_evidence_only_reads_or_counts_applicants_live_documents(email_events):
    scope = _setup_application()
    required = ["authorization_letter", "kra_pin_certificate"]
    verification_id = _request_further(scope, required)
    _evidence(scope, required[0], own=False)
    _evidence(scope, required[0], own=False, scoped=False)
    _evidence(scope, required[1], tenant_id="different-tenant")
    unusable = _evidence(
        scope, required[1], expires_at=datetime.now(timezone.utc) - timedelta(hours=1),
    )
    payload = {"verification_request_id": verification_id}
    body, status = _post(
        routes.get_application_verification, scope[-1], method="GET", actor=_applicant(scope),
    )
    assert status == 200, body
    assert body["missing_document_types"] == required
    assert [row["id"] for row in body["documents"]] == [unusable]
    body, status = _post(routes.submit_application_verification, scope[-1], actor=_applicant(scope), payload=payload)
    assert status == 400, body
    assert body["missing_document_types"] == required
    with SessionLocal() as session:
        session.get(OnboardingEvidenceDocument, unusable).is_current = False
        session.commit()
    first = _evidence(scope, required[0], scoped=False)  # applicant-owned legacy evidence
    second = _evidence(scope, required[1], version=2)
    body, status = _post(
        routes.get_application_verification, scope[-1], method="GET", actor=_applicant(scope),
    )
    assert status == 200, body
    assert body["missing_document_types"] == []
    assert {document["id"] for document in body["documents"]} == {first, second}
    body, status = _post(
        routes.submit_application_verification, scope[-1], actor=_applicant(scope),
        payload={"verification_request_id": "stale-id"},
    )
    assert status == 409 and body["error"] == "verification_request_changed"
    body, status = _post(routes.submit_application_verification, scope[-1], actor=_applicant(scope), payload=payload)
    assert status == 202, body


def test_further_rejection_returns_to_action_and_enqueues_real_notification_per_packet():
    from pesaguard_backend_pipeline.communications.models import CommunicationNotification, CommunicationOutboxEntry

    scope = _setup_application()
    kind = "authorization_letter"
    verification_id = _request_further(scope, [kind])
    body, status = _post(
        routes.review_verification_request, verification_id,
        payload={"decision": "rejected", "reason": "Please replace this evidence."},
    )
    assert status == 409, body  # request not yet submitted
    evidence_id = _evidence(scope, kind)

    for i in range(2):
        body, status = _post(routes.submit_application_verification, scope[-1], actor=_applicant(scope))
        assert status == 202, body
        body, status = _post(
            routes.review_verification_request, verification_id,
            payload={"decision": "rejected", "reason": "Please replace this evidence."},
        )
        assert status == 200, body
        assert body["application_status"] == "ACTION_REQUIRED"
        with SessionLocal() as session:
            submission = session.get(OnboardingSubmission, scope[-2])
            assert submission.application_status == "ACTION_REQUIRED"
            assert submission.status == "needs_information"
            notifications = session.query(CommunicationNotification).filter_by(
                template_id="onboarding.further_verification_not_accepted", tenant_id=scope[0],
            ).all()
            assert len(notifications) == i + 1
            assert all(notice.status == "queued" for notice in notifications)
            assert session.query(CommunicationOutboxEntry).filter(
                CommunicationOutboxEntry.notification_id.in_([notice.id for notice in notifications]),
            ).count() == i + 1
            assert all("Please replace this evidence" not in notice.message for notice in notifications)
        body, status = _post(
            routes.get_application_verification, scope[-1], method="GET", actor=_applicant(scope),
        )
        assert status == 200 and body["missing_document_types"] == [kind]
        body, status = _post(routes.submit_application_verification, scope[-1], actor=_applicant(scope))
        assert status == 400 and body["missing_document_types"] == [kind]
        with SessionLocal() as session:
            session.get(OnboardingEvidenceDocument, evidence_id).is_current = False
            session.commit()
        evidence_id = _evidence(scope, kind, version=i + 2)


def test_further_satisfaction_does_not_override_base_verification_or_allow_pending_approval(email_events):
    for verified in (False, True):
        scope = _setup_application(verified=verified)
        verification_id = _request_further(scope, [])
        body, status = _review(scope[-1], "approve")
        assert status == 409, body
        assert body["error"] == "further_verification_pending"
        body, status = _post(routes.submit_application_verification, scope[-1], actor=_applicant(scope))
        assert status == 202, body
        body, status = _post(
            routes.review_verification_request, verification_id,
            payload={"decision": "satisfied", "reason": "Follow-up evidence accepted."},
        )
        assert status == 200, body
        with SessionLocal() as session:
            assert session.get(OnboardingSubmission, scope[-2]).organization_verification_status == (
                "VERIFIED" if verified else "SUBMITTED"
            )
            assert session.get(UserAccount, scope[2]).attributes["organization_verification"]["status"] == (
                "verified" if verified else "review_required"
            )
        body, status = _review(scope[-1], "approve")
        assert status == 200, body
        assert body["status"] == ("ACTIVE" if verified else "APPROVED")


def test_provisioning_retries_latest_application_and_does_not_reuse_old_success(email_events):
    scope = _setup_application(verified=True)
    tenant_id, organization_id, user_id, old_id, old_reference = scope
    with SessionLocal() as session:
        old = session.get(OnboardingSubmission, old_id)
        old.application_status = "REJECTED"
        old.status = "rejected"
        old.created_at = datetime.now(timezone.utc) - timedelta(days=1)
        latest_reference = f"PG-{uuid4().hex[:12].upper()}"
        latest_id = f"submission-{uuid4().hex[:16]}"
        latest = OnboardingSubmission(
            id=latest_id, tenant_id=tenant_id, organization_id=organization_id,
            requested_by_user_id=user_id, application_reference=latest_reference, application_status="APPROVED",
            organization_verification_status="VERIFIED", status="approved",
            activation_workflow_id=old.activation_workflow_id,
            idempotency_key=f"new-{latest_id}",
        )
        session.add(latest)
        record_approval(session, latest)
        job_id = f"provision-{uuid4().hex[:16]}"
        session.add(OnboardingProvisioningJob(
            id=job_id, tenant_id=tenant_id, organization_id=organization_id,
            submission_id=old_id, status="completed", attempt_count=1,
            idempotency_key=f"onboarding-provision:{old_id}", completed_at=datetime.now(timezone.utc),
        ))
        session.commit()
    body, status = _post(routes.onboarding_provisioning_status, organization_id, method="GET")
    assert status == 200, body
    assert body["application_reference"] == latest_reference
    assert body["job"] is None
    body, status = _post(
        routes.retry_onboarding_provisioning, organization_id,
        query_string={"application_reference": old_reference},
    )
    assert status == 409 and body["error"] == "provisioning_application_changed"
    body, status = _post(routes.retry_onboarding_provisioning, organization_id)
    assert status == 200 and body["application_status"] == "ACTIVE", body
    assert body["attempt_count"] == 2
    assert [event["application_reference"] for event in email_events] == [latest_reference]
    with SessionLocal() as session:
        job = session.get(OnboardingProvisioningJob, job_id)
        assert job.submission_id == latest_id
        assert job.status == "completed"
        assert session.get(OnboardingSubmission, old_id).application_status == "REJECTED"
        assert {step.submission_id for step in session.query(OnboardingProvisioningStep).filter_by(job_id=job_id)} == {latest_id}


def test_review_cannot_accept_a_packet_after_its_required_file_was_replaced(email_events):
    scope = _setup_application()
    kind = "authorization_letter"
    verification_id = _request_further(scope, [kind])
    evidence_id = _evidence(scope, kind)
    body, status = _post(routes.submit_application_verification, scope[-1], actor=_applicant(scope))
    assert status == 202, body
    with SessionLocal() as session:
        session.get(OnboardingEvidenceDocument, evidence_id).is_current = False
        session.commit()
    _evidence(scope, kind, version=2)
    body, status = _post(
        routes.review_verification_request, verification_id,
        payload={"decision": "satisfied", "reason": "Check exact submitted evidence."},
    )
    assert status == 409 and body["error"] == "verification_evidence_changed"
    assert [event["event_type"] for event in email_events] == ["application_further_verification_required"]


def test_old_verification_request_cannot_change_new_review(email_events):
    scope = _setup_application()
    first_request = _request_further(scope, [])
    body, status = _post(routes.submit_application_verification, scope[-1], actor=_applicant(scope))
    assert status == 202, body
    second_request = _request_further(scope, [])
    assert first_request != second_request
    body, status = _post(
        routes.review_verification_request, first_request,
        payload={"decision": "satisfied", "reason": "Superseded request."},
    )
    assert status == 409 and body["error"] == "verification_request_not_reviewable"
    with SessionLocal() as session:
        assert session.get(OnboardingSubmission, scope[-2]).application_status == "ACTION_REQUIRED"
        assert session.get(OnboardingVerificationRequest, second_request).status == "REQUESTED"
