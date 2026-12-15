"""Staff routes expose only the assisted case and its scope-matching application."""
import json
from uuid import uuid4

from flask import g

from app_4_advanced_features import SessionLocal, app
from auth_rbac import User
from models import AssistedOnboardingCase, OnboardingSubmission, Organization, OrganizationApproval
from pesaguard_backend_pipeline.data_protection import encrypt_value
from pesaguard_backend_pipeline import onboarding_workflow_routes as routes


def _fixture():
    key = uuid4().hex[:14]
    tenant, organization, case, ref = key, "org-" + key, "case-" + key, "PG-" + key.upper()
    with SessionLocal() as session:
        session.add(Organization(
            id=organization, tenant_id=tenant, name="Test", slug="slug-" + key,
            onboarding_method="ASSISTED", status="pending_verification",
        ))
        session.flush()
        session.add(AssistedOnboardingCase(
            id=case, tenant_id=tenant, organization_id=organization,
            created_by_user_id="test-preparer", status="submitted",
            encrypted_details=encrypt_value(json.dumps({"organization_name": "Test"})),
        ))
        session.flush()
        session.add(OrganizationApproval(
            id="workflow-" + key, tenant_id=tenant, organization_id=organization,
            request_type="onboarding_submission", requested_by="test-applicant", status="pending",
        ))
        session.flush()
        session.add(OnboardingSubmission(
            id="sub-" + key, tenant_id=tenant, organization_id=organization,
            requested_by_user_id="test-applicant", application_reference=ref,
            onboarding_method="ASSISTED", application_status="SUBMITTED", assisted_case_id=case,
            current_step="review", organization_verification_status="SUBMITTED",
            activation_workflow_id="workflow-" + key,
            idempotency_key="sub-" + key, status="submitted",
        ))
        session.commit()
    return tenant, organization, case, ref


def _staff(endpoint, *args, tenant, method="GET", query=None, body=None):
    with app.test_request_context("/", query_string=query, method=method, json=body):
        g.user = User("staff", "staff", tenant, ["platform-admin"], ["manage:all_tenants"])
        response, status = endpoint.__wrapped__(*args)
        return response.get_json(), status


def test_assisted_routes_require_authenticated_staff():
    client = app.test_client()
    for path in (
        "/admin/assisted-access",
        "/admin/assisted-cases/case-not-found",
        "/admin/applications/PG-NOT-FOUND",
    ):
        assert client.get("/auth/onboarding" + path).status_code == 401


def test_staff_case_and_application_deep_links_are_linked_and_tenant_scoped():
    tenant, _organization, case, ref = _fixture()
    access, status = _staff(routes.get_assisted_admin_access, tenant=tenant)
    assert status == 200 and access == {"allowed": True}
    item, status = _staff(routes.get_admin_assisted_onboarding_case, case, tenant=tenant)
    assert status == 200 and item["case"]["application_reference"] == ref
    item, status = _staff(routes.get_assisted_admin_application, ref, tenant=tenant)
    assert status == 200 and item["application"]["assisted_case_id"] == case
    assert item["application"]["organization_verification_status"] == "SUBMITTED"
    assert _staff(routes.get_admin_assisted_onboarding_case, case, tenant="other")[1] == 404
    assert _staff(routes.get_assisted_admin_application, ref, tenant="other")[1] == 404
    page, status = _staff(routes.list_assisted_onboarding_cases, tenant=tenant, query={"limit": 1, "offset": 1})
    assert status == 200 and page["total"] == 1 and page["items"] == []


def test_exact_provisioning_reference_and_assisted_review_scope():
    tenant, organization, _case, ref = _fixture()
    result, status = _staff(routes.onboarding_provisioning_status, organization, tenant=tenant, query={
        "method": "ASSISTED", "application_reference": "PG-DIFFERENT",
    })
    assert status == 409 and result["error"] == "provisioning_application_changed"
    assert _staff(routes.onboarding_provisioning_status, organization, tenant="other", query={
        "method": "ASSISTED", "application_reference": ref,
    })[1] == 404
    assert _staff(routes.review_onboarding_application, ref, tenant="other", method="POST", query={
        "method": "ASSISTED",
    }, body={"decision": "start_review", "reason": "Review the application."})[1] == 404

