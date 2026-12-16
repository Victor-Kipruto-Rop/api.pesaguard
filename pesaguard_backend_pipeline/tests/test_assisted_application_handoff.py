"""Synthetic end-to-end checks for the assisted applicant ownership boundary."""

import hashlib
from io import BytesIO
from types import SimpleNamespace
from uuid import uuid4

import pytest

import app_4_advanced_features as api
import background_tasks
import reconciliation_job
from auth_rbac import AuthRBAC
from models import (
    AssistedOnboardingCase, OnboardingSubmission, OnboardingTimelineEvent, Organization, OrganizationApproval,
    OrganizationInvitation, UserAccount,
)
from pesaguard_backend_pipeline import api_core_jobs
from pesaguard_backend_pipeline import onboarding_workflow_routes as flows
from pesaguard_backend_pipeline.communications.models import CommunicationNotification
from workspace_activation_fixtures import seed_staff_reviewer


@pytest.fixture
def setup(monkeypatch):
    invites = []
    monkeypatch.setattr(flows, "_invitation_email", lambda **data: invites.append(data) or SimpleNamespace(ok=True))
    accepted_mail = lambda **_kw: SimpleNamespace(ok=True, message_id="synthetic-mail", error_code=None)
    for mailer in ("send_verification_otp_email", "send_welcome_onboarding_email", "send_new_login_detected_email"):
        monkeypatch.setattr(api, mailer, accepted_mail)
    monkeypatch.setattr(reconciliation_job, "AuditSession", api.SessionLocal)
    monkeypatch.setattr(
        background_tasks, "enqueue_onboarding_submission",
        lambda *_: {"status": "queued", "job_id": f"test-{uuid4().hex}"},
    )
    for prefix, path in (("TERMS", "terms"), ("PRIVACY", "privacy"), ("DPA", "dpa")):
        monkeypatch.setenv(f"PESAGUARD_ONBOARDING_{prefix}_VERSION", "test-1")
        monkeypatch.setenv(f"PESAGUARD_ONBOARDING_{prefix}_URL", f"https://www.pesaguard.co.ke/{path}")
    monkeypatch.setenv("PESAGUARD_ONBOARDING_DOCUMENT_REQUIREMENTS", '{"SACCO":["certificate_of_incorporation"]}')
    with api.SessionLocal() as session:
        starter, tenant = seed_staff_reviewer(session)
        reviewer, _ = seed_staff_reviewer(session, tenant_id=tenant)
        session.commit()
    client = api.app.test_client()
    staff = _headers(starter, tenant, "platform-admin")
    review = _headers(reviewer, tenant, "platform-admin")
    return client, invites, tenant, starter, staff, review


def _headers(user, tenant, role):
    token = AuthRBAC.generate_token(user_id=user, tenant_id=tenant, username=user, roles=[role], email_verified=True)
    return {"Authorization": f"Bearer {token}"}


def _create_case(client, staff, *, email=None):
    key = uuid4().hex[:12]
    payload = {
        "organization_name": f"Assisted test workspace {key}", "organization_type": "SACCO",
        "administrator_email": email or f"admin-{key}@example.test", "registration_number": f"REG-{key}",
    }
    response = client.post("/auth/onboarding/admin/assisted-cases", headers=staff, json=payload)
    assert response.status_code == 201, response.get_json()
    return response.get_json()["case"]["id"], payload


def _invite_and_accept(client, invites, tenant, staff, case_id, case):
    response = client.post(f"/auth/onboarding/admin/assisted-cases/{case_id}/invite-administrator", headers=staff)
    assert response.status_code == 201, response.get_json()
    organization_id = response.get_json()["organization_id"]
    invitation_id = response.get_json()["invitation"]["id"]
    token = invites[-1]["token"]
    email = case["administrator_email"]
    registered = client.post("/auth/register", json={
        "username": email, "email": email, "password": "Fjord-Larch-452!Comet", "invitation_token": token,
    })
    assert registered.status_code == 201, registered.get_json()
    user_id = registered.get_json()["user"]["id"]
    verified = client.post("/auth/verify-email", json={
        "email": email, "tenant_id": tenant, "token": registered.get_json()["verification_token"],
    })
    assert verified.status_code == 200, verified.get_json()
    authenticated = {"Authorization": f"Bearer {verified.get_json()['access_token']}"}
    joined = client.post("/auth/invitations/accept", headers=authenticated, json={"token": token})
    assert joined.status_code == 200, joined.get_json()
    assert AuthRBAC.verify_token(verified.get_json()["access_token"]) is None
    return organization_id, invitation_id, user_id, _headers(user_id, tenant, "operator")


def test_assisted_case_ownership_receipt_correction_and_canonical_activation(setup):
    client, invites, tenant, starter, staff, reviewer = setup
    case_id, case = _create_case(client, staff)
    organization_id, invitation_id, user_id, applicant = _invite_and_accept(
        client, invites, tenant, staff, case_id, case,
    )
    with api.SessionLocal() as session:
        submission = session.query(OnboardingSubmission).filter_by(tenant_id=tenant, organization_id=organization_id).one()
        reference = submission.application_reference
        submission_id = submission.id
        assert submission.requested_by_user_id == user_id
        assert submission.invitation_id == invitation_id and submission.assisted_case_id == case_id
        assert submission.application_status == "IN_PROGRESS" and submission.submitted_at is None
        assert submission.metadata_json["assisted_invitation_created_by"] == starter
        workflow = session.get(OrganizationApproval, submission.activation_workflow_id)
        assert workflow.requested_by == user_id
        assert workflow.approval_metadata["invited_by_user_id"] == starter
        assert session.get(AssistedOnboardingCase, case_id).status == "in_progress"
        assert session.get(Organization, organization_id).owner_user_id == user_id

    org_data = {
        "organization_name": case["organization_name"], "organization_type": "SACCO",
        "registration_number": case["registration_number"], "registration_status": "Yes",
        "registration_country": "Kenya", "registration_authority": "Business Registration Service",
        "tax_identifier": "A123456789B", "business_email": case["administrator_email"],
        "contact_phone": "+254700000011", "industry": "Financial Services", "region": "Nairobi",
        "city": "Nairobi", "physical_address": "1 Sample Road", "workspace_name": case["organization_name"],
        "workspace_slug": f"assisted-{uuid4().hex[:12]}",
        "default_currency": "KES", "time_zone": "Africa/Nairobi",
    }
    for step, data in (
        ("organization", org_data),
        ("verification", {"license_sector": "not_applicable", "submitter_is_director": True}),
        ("review", {"terms_accepted": True}),
    ):
        result = client.post("/auth/onboarding/progress", headers=applicant, json={"current_step": step, "data": data})
        assert result.status_code == 200, result.get_json()
    uploaded = client.post("/auth/onboarding/verification-documents", headers=applicant, data={
        "document_type": "certificate_of_incorporation",
        "file": (BytesIO(b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF"), "sample.pdf"),
    })
    assert uploaded.status_code == 201, uploaded.get_json()
    verified = client.post("/auth/onboarding/verification/submit", headers=applicant)
    assert verified.status_code in {200, 202}, verified.get_json()

    def submit():
        review = client.get(f"/auth/onboarding/review/{organization_id}", headers=applicant)
        assert review.status_code == 200, review.get_json()
        body = review.get_json()
        result = client.post("/auth/onboarding/submissions", headers={**applicant, "Idempotency-Key": uuid4().hex}, json={
            "organization_id": organization_id,
            "agreements": [{k: row[k] for k in ("id", "version")} for row in api._configured_onboarding_agreements()],
            "confirmed_application_version": body["application_version"],
        })
        assert result.status_code == 202, result.get_json()
        assert result.get_json()["application_reference"] == reference
        assert api_core_jobs.process_onboarding_submission(tenant, organization_id, submission_id)["status"] == "submitted"

    submit()
    status = client.get(f"/auth/onboarding/submission/{reference}", headers=applicant)
    assert status.status_code == 200, status.get_json()
    with api.SessionLocal() as session:
        assert session.get(AssistedOnboardingCase, case_id).status == "submitted"
        assert session.query(CommunicationNotification).filter_by(
            correlation_id=submission_id, recipient=case["administrator_email"],
            template_id="onboarding.application_submission_confirmation",
        ).count() == 1
        receipt = session.query(OnboardingTimelineEvent).filter_by(
            tenant_id=tenant, submission_id=submission_id, event_type="applicant_application_confirmed",
        ).one()
        version = receipt.details["application_version"]
        revision = receipt.details["revision_number"]
        # SQLite ignores String(length), so assert the PostgreSQL contract
        # here as well as preserving the original input in the receipt.
        timeline_key_limit = OnboardingTimelineEvent.__table__.c.idempotency_key.type.length
        assert len(f"applicant-confirmation:{submission_id}:{revision}:{version}") > timeline_key_limit
        expected = hashlib.sha256(f"{submission_id}:{revision}:{version}".encode("utf-8")).hexdigest()
        assert receipt.idempotency_key == f"applicant-confirmation:{expected}"
        assert len(receipt.idempotency_key) <= timeline_key_limit

    blocked_cancel = client.post(f"/auth/onboarding/admin/assisted-cases/{case_id}/cancel", headers=staff)
    assert blocked_cancel.status_code == 409, blocked_cancel.get_json()
    review_route = f"/auth/onboarding/admin/applications/{reference}/review"
    refused = client.post(review_route, headers=staff, json={"decision": "approve", "reason": "Synthetic review"})
    assert refused.status_code == 409 and refused.get_json()["error"] == "reviewer_separation_of_duties"
    correction = client.post(review_route, headers=reviewer, json={
        "decision": "request_information", "reason": "Confirm the organization's contact settings.",
        "information_requests": [{
            "section": "organization_details", "responsible_party": "applicant",
            "requested_information": "Confirm or update the contact telephone.",
        }],
    })
    assert correction.status_code == 200, correction.get_json()
    with api.SessionLocal() as session:
        assert session.get(AssistedOnboardingCase, case_id).status == "action_required"
    changed = client.post("/auth/onboarding/progress", headers=applicant, json={
        "current_step": "organization", "data": {"contact_phone": "+254700000099"},
    })
    assert changed.status_code == 200, changed.get_json()
    submit()

    verification_decision = client.post(
        f"/auth/review/onboarding-verification/{verified.get_json()['job_id']}",
        headers={**reviewer, "Idempotency-Key": uuid4().hex},
        json={"decision": "approve", "reason": "Synthetic verification accepted."},
    )
    assert verification_decision.status_code == 200, verification_decision.get_json()
    complete = client.post(review_route, headers=reviewer, json={"decision": "approve", "reason": "Synthetic final review"})
    assert complete.status_code == 200 and complete.get_json()["status"] == "ACTIVE", complete.get_json()
    with api.SessionLocal() as session:
        assert session.get(AssistedOnboardingCase, case_id).status == "active"
        assert session.get(OnboardingSubmission, submission_id).provisioning_status == "ACTIVE"
    destination = client.get("/auth/onboarding/access-resolution", headers=applicant)
    assert destination.status_code == 200 and destination.get_json()["destination"] == "dashboard", destination.get_json()


def test_incompatible_existing_administrator_is_not_emailed_and_cancelled_case_stays_closed(setup):
    client, invites, tenant, _starter, staff, _reviewer = setup
    email = f"existing-{uuid4().hex}@example.test"
    with api.SessionLocal() as session:
        session.add(UserAccount(id=f"existing-{uuid4().hex}", tenant_id="different-tenant", username=email,
                                email=email, status="active", attributes={"email_verified": True}))
        session.commit()
    case_id, _ = _create_case(client, staff, email=email)
    conflict = client.post(f"/auth/onboarding/admin/assisted-cases/{case_id}/invite-administrator", headers=staff)
    assert conflict.status_code == 409 and conflict.get_json()["error"] == "assisted_administrator_account_conflict"
    assert not invites
    cancelled = client.post(f"/auth/onboarding/admin/assisted-cases/{case_id}/cancel", headers=staff)
    assert cancelled.status_code == 200
    refused = client.post(f"/auth/onboarding/admin/assisted-cases/{case_id}/invite-administrator", headers=staff)
    assert refused.status_code == 409 and refused.get_json()["error"] == "assisted_case_not_editable"
    assert not invites
    with api.SessionLocal() as session:
        assert session.get(AssistedOnboardingCase, case_id).status == "cancelled"
        assert session.query(OrganizationInvitation).filter_by(tenant_id=tenant, assisted_case_id=case_id).count() == 0


def test_assisted_replacement_preserves_prior_invitation_and_claims_same_draft(setup):
    from models import OnboardingTimelineEvent

    client, invites, tenant, starter, staff, _reviewer = setup
    case_id, case = _create_case(client, staff)
    invite_route = f"/auth/onboarding/admin/assisted-cases/{case_id}/invite-administrator"
    original = client.post(invite_route, headers=staff)
    assert original.status_code == 201, original.get_json()
    original_id = original.get_json()["invitation"]["id"]
    organization_id = original.get_json()["organization_id"]
    email = case["administrator_email"]
    registered = client.post("/auth/register", json={
        "username": email, "email": email, "password": "Fjord-Larch-452!Comet",
        "invitation_token": invites[-1]["token"],
    })
    assert registered.status_code == 201, registered.get_json()
    applicant = registered.get_json()["user"]["id"]
    verified = client.post("/auth/verify-email", json={
        "email": email, "tenant_id": tenant, "token": registered.get_json()["verification_token"],
    })
    assert verified.status_code == 200, verified.get_json()
    _bearer = {"Authorization": f"Bearer {verified.get_json()['access_token']}"}
    with api.SessionLocal() as session:
        original_draft = session.query(OnboardingSubmission).filter_by(
            tenant_id=tenant, organization_id=organization_id,
        ).one().id
    assert client.post(invite_route, headers=staff).status_code == 409
    assert len(invites) == 1
    revoked = client.post(f"/auth/onboarding/admin/invitations/{original_id}/revoke", headers=staff)
    assert revoked.status_code == 200, revoked.get_json()
    replacement = client.post(invite_route, headers=staff)
    assert replacement.status_code == 201, replacement.get_json()
    latest_id = replacement.get_json()["invitation"]["id"]
    assert latest_id != original_id and len(invites) == 2
    response = client.post("/auth/invitations/accept", headers=_bearer, json={"token": invites[-1]["token"]})
    assert response.status_code == 200, response.get_json()
    with api.SessionLocal() as session:
        assert session.get(OrganizationInvitation, original_id).status == "revoked"
        assert session.get(OrganizationInvitation, latest_id).accepted_by_user_id == applicant
        submission = session.query(OnboardingSubmission).filter_by(tenant_id=tenant, organization_id=organization_id).one()
        assert submission.id == original_draft
        assert submission.requested_by_user_id == applicant
        assert submission.metadata_json["assisted_invitation_created_by"] == starter
        audit = session.query(OnboardingTimelineEvent).filter_by(
            tenant_id=tenant, event_type="assisted_invitation_replaced", submission_id=original_draft,
        ).one()
        assert audit.details == {"previous_invitation_id": original_id, "invitation_id": latest_id}


def test_conflicting_assisted_link_leaves_pending_invite_and_session_unmodified(setup):
    client, invites, tenant, starter, staff, _reviewer = setup
    case_id, case = _create_case(client, staff)
    issued = client.post(f"/auth/onboarding/admin/assisted-cases/{case_id}/invite-administrator", headers=staff)
    assert issued.status_code == 201
    org_id = issued.get_json()["organization_id"]
    invite_id = issued.get_json()["invitation"]["id"]
    token = invites[-1]["token"]
    email = case["administrator_email"]
    registered = client.post("/auth/register", json={
        "username": email, "email": email, "password": "Fjord-Larch-452!Comet", "invitation_token": token,
    })
    assert registered.status_code == 201
    verified = client.post("/auth/verify-email", json={
        "email": email, "tenant_id": tenant, "token": registered.get_json()["verification_token"],
    })
    assert verified.status_code == 200
    access = verified.get_json()["access_token"]
    applicant_id = registered.get_json()["user"]["id"]
    # Simulate a stale administrator link before acceptance; the authenticated
    # applicant must not acquire a different organization or partial membership.
    with api.SessionLocal() as session:
        session.get(AssistedOnboardingCase, case_id).invitation_id = None
        session.commit()
    rejected = client.post("/auth/invitations/accept", headers={"Authorization": f"Bearer {access}"}, json={"token": token})
    assert rejected.status_code == 409
    assert rejected.get_json()["error"]["code"] == "assisted_invitation_unavailable"
    assert AuthRBAC.verify_token(access) is not None
    with api.SessionLocal() as session:
        assert session.get(Organization, org_id).owner_user_id is None
        assert session.get(UserAccount, applicant_id).attributes["pending_signup_invitation_id"] == invite_id
        assert session.get(OrganizationInvitation, invite_id).status == "pending"
        submission = session.query(OnboardingSubmission).filter_by(tenant_id=tenant, organization_id=org_id).one()
        assert submission.requested_by_user_id == starter
        assert session.get(OrganizationApproval, submission.activation_workflow_id).requested_by == starter


def test_misconfigured_invite_email_does_not_create_or_rotate_an_invitation(setup, monkeypatch):
    client, invites, tenant, _starter, staff, _reviewer = setup
    case_id, _case = _create_case(client, staff)
    path = f"/auth/onboarding/admin/assisted-cases/{case_id}/invite-administrator"

    monkeypatch.setenv("PESAGUARD_APP_URL", "https://wrong-origin.example.test")
    denied = client.post(path, headers=staff)
    assert denied.status_code == 503
    assert denied.get_json()["error"] == "invitation_email_unavailable"
    assert not invites
    with api.SessionLocal() as session:
        case = session.query(AssistedOnboardingCase).filter_by(tenant_id=tenant, id=case_id).one()
        assert case.organization_id is None and case.invitation_id is None
        assert session.query(OrganizationInvitation).filter_by(assisted_case_id=case_id).count() == 0

    monkeypatch.setenv("PESAGUARD_APP_URL", "http://localhost:5173")
    created = client.post(path, headers=staff)
    assert created.status_code == 201
    invitation_id = created.get_json()["invitation"]["id"]
    with api.SessionLocal() as session:
        digest = session.get(OrganizationInvitation, invitation_id).token_digest
    monkeypatch.setenv("PESAGUARD_APP_URL", "https://wrong-origin.example.test")
    result = client.post(f"/auth/onboarding/admin/invitations/{invitation_id}/resend", headers=staff)
    assert result.status_code == 503
    assert len(invites) == 1
    with api.SessionLocal() as session:
        assert session.get(OrganizationInvitation, invitation_id).token_digest == digest
