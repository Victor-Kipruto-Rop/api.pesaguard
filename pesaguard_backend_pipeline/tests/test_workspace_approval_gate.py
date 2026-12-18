"""Workspace access requires current approval across navigation and data APIs."""

from types import SimpleNamespace
from unittest.mock import MagicMock, Mock

import pytest
from flask import Flask

from pesaguard.modules.identity import auth_rbac
from pesaguard.modules.onboarding import workflow_routes as routes


@pytest.fixture
def workspace(monkeypatch):
    tenant_id = "tenant-test"
    organization_id = "organization-test"
    user_id = "user-test"
    principal = SimpleNamespace(tenant_id=tenant_id, user_id=user_id, organization_id=organization_id)
    organization = SimpleNamespace(
        id=organization_id,
        status="active",
        owner_user_id=user_id,
        settings={"activation": {"status": "ACTIVE", "activated_by_user_id": "historical-admin"}},
    )
    account = SimpleNamespace(
        status="active",
        attributes={
            "email_verified": True,
            "onboarding_completed": True,
            "organization_id": organization_id,
        },
    )
    membership = SimpleNamespace(active=True, organization_id=organization_id)
    session = MagicMock()
    session.__enter__.return_value = session
    queries = {}
    session.query.side_effect = lambda model: queries.setdefault(model, Mock())
    query = session.query
    query(routes.UserAccount).filter_by().first.return_value = account
    query(routes.Organization).filter_by().first.return_value = organization
    query(routes.Organization.status).filter_by().scalar.return_value = organization.status
    query(routes.OrganizationMembership).filter_by().all.return_value = [membership]
    query(routes.OrganizationMembership).filter_by().first.return_value = membership
    query(routes.OrganizationMembership.id).filter_by().first.return_value = membership
    query(routes.OnboardingAppeal).filter_by().order_by().first.return_value = None
    monkeypatch.setattr(auth_rbac, "_ensure_revocation_store_ready", lambda: None)
    monkeypatch.setattr(auth_rbac, "_RevocationSession", lambda: session)
    monkeypatch.setattr(auth_rbac.AuthRBAC, "check_permission", lambda *_args: False)
    monkeypatch.setattr(routes, "_session_factory", lambda: lambda: session)
    monkeypatch.setattr(routes, "_principal", lambda: principal)
    monkeypatch.setattr(routes, "_tenant_id", lambda _: tenant_id)
    monkeypatch.setattr(routes, "_user_id", lambda _: user_id)
    monkeypatch.setattr(routes, "pending_applicant_submission_delivery", lambda *_args: None)
    app = Flask(__name__)

    def result():
        with app.test_request_context():
            response, status = routes.resolve_onboarding_access.__wrapped__()
            assert status == 200
            return response.get_json()

    return SimpleNamespace(
        organization=organization,
        account=account,
        principal=principal,
        result=result,
        set_submission=lambda submission: setattr(
            query(routes.OnboardingSubmission).filter_by().order_by().first,
            "return_value",
            submission,
        ),
    )


@pytest.mark.parametrize("is_owner", [True, False])
@pytest.mark.parametrize(
    ("application_status", "provisioning_status", "verification_status", "destination"),
    [
        ("SUBMITTED", "NOT_STARTED", "UNDER_REVIEW", "application_status"),
        ("UNDER_REVIEW", "NOT_STARTED", "UNDER_REVIEW", "application_status"),
        ("WITHDRAWN", "NOT_STARTED", "NOT_STARTED", "application_status"),
        ("DRAFT", "NOT_STARTED", "NOT_STARTED", "onboarding"),
        ("ACTIVE", "NOT_STARTED", "VERIFIED", "activation_status"),
        ("ACTIVE", "ACTIVE", "UNDER_REVIEW", "pending_admin_approval"),
        ("ACTIVE", "ACTIVE", "VERIFIED", "dashboard"),
        ("ACTIVE", "ACTIVE", "NOT_REQUIRED", "dashboard"),
    ],
)
def test_workspace_gate_and_access_resolution_use_latest_application(
    workspace, is_owner, application_status, provisioning_status, verification_status, destination,
):
    if not is_owner:
        workspace.organization.owner_user_id = "different-owner"
    workspace.set_submission(SimpleNamespace(
        id="submission-test",
        application_status=application_status,
        provisioning_status=provisioning_status,
        organization_verification_status=verification_status,
    ))
    assert auth_rbac._organization_workspace_access_allowed(workspace.principal) is (destination == "dashboard")
    assert workspace.result()["destination"] == destination


def test_explicit_legacy_approval_works_only_without_a_current_application(workspace):
    workspace.set_submission(None)
    assert auth_rbac._organization_workspace_access_allowed(workspace.principal)
    assert workspace.result() == {"destination": "dashboard", "code": "ACTIVE_LEGACY_APPROVAL"}
    workspace.organization.settings = {}
    assert not auth_rbac._organization_workspace_access_allowed(workspace.principal)
    assert workspace.result()["destination"] == "pending_admin_approval"


def test_active_application_still_requires_an_active_organization(workspace):
    workspace.set_submission(SimpleNamespace(
        id="submission-test",
        application_status="ACTIVE",
        provisioning_status="ACTIVE",
        organization_verification_status="VERIFIED",
    ))
    workspace.organization.status = "withdrawn"
    assert not auth_rbac._organization_workspace_access_allowed(workspace.principal)
    assert workspace.result()["destination"] == "activation_status"


def test_onboarding_completion_flag_cannot_be_absent_even_for_currently_approved_workspace(workspace):
    workspace.set_submission(SimpleNamespace(
        id="submission-test",
        application_status="ACTIVE",
        provisioning_status="ACTIVE",
        organization_verification_status="VERIFIED",
    ))
    workspace.account.attributes.pop("onboarding_completed")
    assert not auth_rbac._organization_workspace_access_allowed(workspace.principal)
    assert workspace.result()["destination"] == "onboarding"
