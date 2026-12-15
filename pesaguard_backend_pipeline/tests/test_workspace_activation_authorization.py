"""Defensive contract checks through the canonical ASGI dashboard/API entrypoint."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app_4_advanced_features import SessionLocal
from auth_rbac import AuthRBAC
from models import OnboardingSubmission, Organization, OrganizationMembership, UserAccount
from pesaguard_backend_pipeline.canonical_app import app
from workspace_activation_fixtures import record_approval, seed_application, seed_staff_reviewer


@pytest.fixture
def api(monkeypatch):
    monkeypatch.setenv("PESAGUARD_API_AUTH_REQUIRED", "1")
    # Other dashboard fixtures reload the dashboard module against a temporary
    # SQLite file. Bind data reads to the same isolated DB as the auth fixtures.
    from pesaguard_backend_pipeline.api import dashboard_app
    monkeypatch.setattr(dashboard_app, "SessionLocal", lambda **_options: SessionLocal())
    with TestClient(app, base_url="https://api.pesaguard.co.ke") as client:
        yield client


def _headers(user_id, tenant_id, role, *, completed=True):
    token = AuthRBAC.generate_token(
        user_id=user_id, username=user_id, tenant_id=tenant_id,
        roles=[role], email_verified=True, onboarding_completed=completed,
    )
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def workspace():
    key = uuid4().hex[:14]
    tenant, organization, owner, member = (f"{label}-{key}" for label in ("tenant", "org", "owner", "member"))
    with SessionLocal() as session:
        session.add(Organization(
            id=organization, tenant_id=tenant, owner_user_id=owner,
            name="Test workspace", slug=key, status="pending_verification", settings={},
        ))
        for user, membership_role, auth_role in ((owner, "owner", "operator"), (member, "read-only", "read-only")):
            session.add(UserAccount(
                id=user, tenant_id=tenant, username=user, email=f"{user}@example.test",
                status="active", roles=[auth_role], attributes={
                    "email_verified": True,
                    "onboarding_completed": True,
                    "organization_id": organization,
                    "organization_verification": {"status": "verified" if user == owner else "not_required"},
                },
            ))
            session.add(OrganizationMembership(
                id=f"{user}-membership", tenant_id=tenant, organization_id=organization,
                user_id=user, role=membership_role, active=True,
            ))
        application = seed_application(session, tenant, organization, owner)
        reviewer, staff_tenant = seed_staff_reviewer(session)
        ids = (tenant, organization, owner, member, application.id, application.application_reference)
        session.commit()
    return ids, _headers(reviewer, staff_tenant, "platform-admin")


def _assert_pending(api, headers, *, check_mutation=False):
    for route in (
        "/api/v1/dashboard/overview",
        "/api/v1/dashboard/setup-status",
        "/providers",
        "/api/v1/mpesa/configuration",
        "/api/v1/integrations/mpesa/status",
    ):
        response = api.get(route, headers=headers)
        assert response.status_code == 403, (route, response.json())
        assert response.json()["code"] == "ACCOUNT_PENDING_APPROVAL", (route, response.json())
    if check_mutation:
        # Defensive authorization contract only: inert request body and no
        # external provider interaction if the private handler is entered.
        response = api.post("/api/v1/integrations/mpesa/connect", headers=headers, json={})
        assert response.status_code == 403, response.json()
        assert response.json()["code"] == "ACCOUNT_PENDING_APPROVAL", response.json()


def test_pending_status_is_readable_but_dashboard_is_unavailable_until_staff_activates(api, workspace):
    (tenant, org, owner, member, _submission, reference), reviewer_headers = workspace
    owner_headers = _headers(owner, tenant, "operator")
    same_member_headers = _headers(member, tenant, "read-only")
    status = api.get("/api/v1/auth/onboarding/access-resolution", headers=owner_headers)
    assert status.status_code == 200, status.json()
    assert status.json()["destination"] == "application_status"
    assert status.json()["code"] == "SUBMITTED"
    _assert_pending(api, owner_headers, check_mutation=True)
    _assert_pending(api, same_member_headers)
    completion = api.post(
        "/api/v1/auth/onboarding/complete", headers=owner_headers, json={"organization_id": org},
    )
    assert completion.status_code == 200, completion.json()
    assert completion.json()["activation_status"] == "PENDING_VERIFICATION"

    approved = api.post(
        f"/api/v1/auth/onboarding/admin/applications/{reference}/review", headers=reviewer_headers,
        json={"decision": "approve", "reason": "Synthetic staff review accepted."},
    )
    assert approved.status_code == 200, approved.json()
    assert approved.json()["status"] == "ACTIVE", approved.json()
    # The same saved browser authorization now sees current staff activation.
    for headers in (owner_headers, same_member_headers):
        route = api.get("/api/v1/auth/onboarding/access-resolution", headers=headers)
        assert route.status_code == 200 and route.json()["destination"] == "dashboard", route.json()
        result = api.get("/api/v1/dashboard/overview", headers=headers)
        assert result.status_code == 200, result.json()


@pytest.mark.parametrize("signals", [
    "raw-organization-active",
    "settings-marker",
    "raw-active-application",
    "missing-verification",
    "missing-provisioning",
    "owner-as-reviewer",
    "superseded-staff-decision",
    "superseded-application",
    "withdrawn-application",
])
def test_incomplete_or_stale_authorization_records_do_not_open_dashboard(api, workspace, signals):
    (tenant, org, owner, member, submission_id, _reference), _reviewer_headers = workspace
    with SessionLocal() as session:
        organization = session.get(Organization, org)
        application = session.get(OnboardingSubmission, submission_id)
        organization.status = "active"
        if signals != "raw-organization-active":
            organization.settings = {"activation": {"status": "ACTIVE", "activated_by_user_id": "nonowner-marker"}}
        if signals not in {"raw-organization-active", "settings-marker"}:
            application.application_status = "ACTIVE"
            application.provisioning_status = "ACTIVE"
        if signals == "missing-verification":
            record_approval(session, application)
            application.organization_verification_status = "SUBMITTED"
        elif signals == "missing-provisioning":
            record_approval(session, application)
            application.provisioning_status = "NOT_STARTED"
        elif signals == "owner-as-reviewer":
            record_approval(session, application, reviewer_id=owner)
        elif signals == "superseded-staff-decision":
            record_approval(session, application, decided_at=datetime.now(UTC) - timedelta(hours=1))
            record_approval(session, application, decision="reject")
        elif signals in {"superseded-application", "withdrawn-application"}:
            record_approval(session, application)
            seed_application(
                session, tenant, org, owner,
                status="WITHDRAWN" if signals == "withdrawn-application" else "UNDER_REVIEW",
                created_at=datetime.now(UTC) + timedelta(seconds=1),
            )
        session.commit()
    for user, role in ((owner, "operator"), (member, "read-only")):
        headers = _headers(user, tenant, role)
        destination = api.get("/api/v1/auth/onboarding/access-resolution", headers=headers)
        assert destination.status_code == 200 and destination.json()["destination"] != "dashboard", destination.json()
        _assert_pending(api, headers)
