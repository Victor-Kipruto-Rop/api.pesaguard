"""Synthetic regressions for the owner-only setup exception."""
from datetime import datetime, timedelta, timezone

from auth_rbac import AuthRBAC
from models import OnboardingSubmission, Organization, UserAccount, UserSession
from test_dashboard_api import dashboard_app  # pytest fixture


def test_only_unsubmitted_owner_can_save_mpesa_draft_not_start_live_setup(dashboard_app, monkeypatch):
    client, module = dashboard_app
    owner = "draft-owner-approval-test"
    tenant = "tenant-a"
    organization_id = "draft-organization-approval-test"
    session_id = "draft-session-approval-test"
    now = datetime.now(timezone.utc)
    with module.SessionLocal() as db:
        db.add(Organization(
            id=organization_id, tenant_id=tenant, name="Draft test", slug="test-draft",
            owner_user_id=owner, status="draft", settings={},
        ))
        db.add(UserAccount(
            id=owner, tenant_id=tenant, username=owner, status="active",
            roles=["operator"], attributes={
                "organization_id": organization_id, "email_verified": True, "onboarding_completed": False,
            },
        ))
        db.add(UserSession(
            id=session_id, tenant_id=tenant, user_id=owner,
            active=True, state="ACTIVE", expires_at=now + timedelta(minutes=20),
            absolute_expires_at=now + timedelta(hours=12), issued_at=now, last_activity_at=now,
        ))
        db.commit()
    token = AuthRBAC.generate_token(
        user_id=owner, username=owner, tenant_id=tenant, roles=["operator"], session_id=session_id,
        email_verified=True, onboarding_completed=False,
    )
    headers = {"Authorization": f"Bearer {token}"}
    monkeypatch.setattr(module.mpesa_integrations, "sync_provider", lambda *_a, **_kw: (
        (_ for _ in ()).throw(AssertionError("draft must not sync an operational provider"))
    ))
    config = {"accountType": "PAYBILL", "shortcode": "600001",
              "businessName": "Draft test", "environment": "sandbox", "draft": True}
    saved = client.put("/api/v1/mpesa/configuration", headers=headers, json=config)
    assert saved.status_code == 200, saved.get_json()
    assert saved.get_json()["draftSaved"] is True
    assert saved.headers["Cache-Control"] == "no-store"
    assert client.get("/api/v1/mpesa/configuration?accountType=PAYBILL", headers=headers).status_code == 200
    for path in ("/api/v1/integrations/mpesa/connect", "/api/v1/mpesa/configuration/test"):
        response = client.post(path, headers=headers, json={})
        assert response.status_code == 403
    assert client.get("/providers", headers=headers).status_code == 403
    assert client.put("/api/v1/mpesa/configuration", headers=headers, json={**config, "draft": False}).status_code == 403

    with module.SessionLocal() as db:
        account = db.get(UserAccount, owner)
        account.attributes = {**account.attributes, "onboarding_completed": True}
        db.get(Organization, organization_id).status = "pending_verification"
        db.add(OnboardingSubmission(
            id="submitted-approval-test", tenant_id=tenant, organization_id=organization_id,
            requested_by_user_id=owner, application_reference="PG-SUBMISSION-TEST",
            application_status="SUBMITTED", status="submitted", activation_workflow_id="pending",
            idempotency_key="submitted-approval-idempotency",
        ))
        db.commit()
    for path in ("/api/v1/mpesa/configuration?accountType=PAYBILL", "/api/v1/integrations/mpesa/status",
                 "/api/v1/dashboard/overview", "/api/v1/dashboard/setup-status", "/providers"):
        response = client.get(path, headers=headers)
        assert response.status_code == 403, path
        assert response.headers["Cache-Control"] == "no-store"
    assert client.put("/api/v1/mpesa/configuration", headers=headers, json=config).status_code == 403


def test_generic_tenant_approval_cannot_activate_an_onboarding_application(dashboard_app):
    from models import OrganizationApproval

    client, module = dashboard_app
    tenant = "tenant-a"
    user_id = "approval-must-use-staff-workflow"
    session_id = "approval-test-session"
    organization_id = "approval-workflow-test-org"
    approval_id = "approval-workflow-test"
    timestamp = datetime.now(timezone.utc)
    with module.SessionLocal() as db:
        db.add(UserAccount(id=user_id, tenant_id=tenant, username=user_id, roles=["platform-admin"],
                           status="active", attributes={"email_verified": True, "onboarding_completed": True}))
        db.add(UserSession(id=session_id, tenant_id=tenant, user_id=user_id, state="ACTIVE", active=True,
                           issued_at=timestamp, last_activity_at=timestamp,
                           expires_at=timestamp + timedelta(minutes=15),
                           absolute_expires_at=timestamp + timedelta(hours=8)))
        db.add(Organization(id=organization_id, tenant_id=tenant, name="Pending application", slug=organization_id,
                            owner_user_id="workspace-applicant", status="pending_verification", settings={}))
        db.add(OrganizationApproval(id=approval_id, tenant_id=tenant, organization_id=organization_id,
                                    request_type="onboarding_submission", status="pending",
                                    requested_by="workspace-applicant"))
        db.commit()
    token = AuthRBAC.generate_token(user_id=user_id, tenant_id=tenant, username=user_id,
                                    roles=["platform-admin"], session_id=session_id, email_verified=True,
                                    onboarding_completed=True)
    response = client.post(f"/api/v1/organizations/{organization_id}/approvals/{approval_id}/review",
                           headers={"Authorization": f"Bearer {token}"},
                           json={"status": "approved", "reason": "Staff review must use the correct workflow."})
    assert response.status_code == 409, response.get_json()
    assert response.get_json()["error"] == "onboarding_review_required"
    with module.SessionLocal() as db:
        assert db.get(Organization, organization_id).status == "pending_verification"
        assert db.get(OrganizationApproval, approval_id).status == "pending"
