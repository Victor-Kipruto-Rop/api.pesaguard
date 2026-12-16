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



def test_staff_reviews_latest_assisted_evidence_and_resolves_only_bound_correction():
    import base64
    import hashlib
    from datetime import datetime, timedelta, timezone

    from app_4_advanced_features import (
        download_onboarding_evidence_review_document, review_onboarding_evidence_document,
    )
    from models import OnboardingEvidenceDocument, OnboardingInformationRequest

    tenant, organization, case, ref = _fixture()
    file_contents = b"synthetic private onboarding evidence"
    document_id, request_id = "doc-" + tenant, "info-" + tenant
    with SessionLocal() as session:
        session.add(OnboardingSubmission(
            id="old-" + tenant, tenant_id=tenant, organization_id=organization,
            requested_by_user_id="test-applicant", application_reference="OLD-" + ref,
            onboarding_method="ASSISTED", application_status="REJECTED", current_step="review",
            activation_workflow_id="workflow-" + tenant,
            idempotency_key="old-" + tenant, status="rejected",
            created_at=datetime.now(timezone.utc) - timedelta(days=2),
        ))
        session.add(OnboardingEvidenceDocument(
            id=document_id, tenant_id=tenant, organization_id=organization, assisted_case_id=case,
            user_id="test-preparer", document_type="certificate_of_incorporation",
            file_name="synthetic.pdf", content_type="application/pdf", size_bytes=len(file_contents),
            encrypted_content=encrypt_value(base64.b64encode(file_contents).decode()),
            content_sha256=hashlib.sha256(file_contents).hexdigest(),
        ))
        session.add(OnboardingEvidenceDocument(
            id="unrelated-" + tenant, tenant_id=tenant, organization_id=organization,
            user_id="unrelated-customer", document_type="authorization_letter",
            file_name="private-other.pdf", content_type="application/pdf", size_bytes=len(file_contents),
            encrypted_content=encrypt_value(base64.b64encode(file_contents).decode()),
            content_sha256=hashlib.sha256(file_contents).hexdigest(),
        ))
        session.add(OnboardingInformationRequest(
            id=request_id, tenant_id=tenant, organization_id=organization,
            submission_id="sub-" + tenant, decision_id="decision-" + tenant,
            requested_by_user_id="staff", section="documents", status="responded",
            encrypted_request=encrypt_value({"requested_information": "Please clarify the synthetic certificate."}),
            encrypted_response=encrypt_value({"response": "Synthetic clarification."}),
        ))
        session.commit()

    scope = {"method": "ASSISTED", "application_reference": ref}
    result, status = _staff(routes.get_assisted_admin_application, ref, tenant=tenant)
    assert status == 200
    evidence, = result["application"]["evidence_documents"]
    assert evidence["id"] == document_id
    assert "encrypted_content" not in evidence and "object_key" not in evidence

    with app.test_request_context("/", query_string=scope):
        g.user = User("staff", "staff", tenant, ["platform-admin"], ["manage:all_tenants"])
        response = download_onboarding_evidence_review_document.__wrapped__(organization, document_id)
        response.direct_passthrough = False
        assert response.get_data() == file_contents
        assert response.headers["Content-Disposition"].startswith("attachment;")
        assert response.headers["Cache-Control"] == "private, no-store"
        assert download_onboarding_evidence_review_document.__wrapped__(organization, "unrelated-" + tenant)[1] == 404

    for actor_tenant, application, expected in ((tenant, "OLD-" + ref, 404), ("other", ref, 404), (tenant, ref, 200)):
        with app.test_request_context(
            "/", method="POST",
            query_string={"method": "ASSISTED", "application_reference": application},
            json={"decision": "verify", "reason": "Synthetic evidence checked."},
            headers={"Idempotency-Key": "test-scoped-doc-review"},
        ):
            g.user = User("staff", "staff", actor_tenant, ["platform-admin"], ["manage:all_tenants"])
            response, status = review_onboarding_evidence_document.__wrapped__(document_id)
            assert status == expected
            if expected == 200:
                assert response.get_json()["status"] == "VERIFIED"

    for actor_tenant, application, expected in ((tenant, "PG-DIFFERENT", 404), ("other", ref, 404), (tenant, ref, 200), (tenant, ref, 409)):
        response, status = _staff(routes.resolve_onboarding_information_request, request_id, tenant=actor_tenant,
            method="POST", query={"method": "ASSISTED", "application_reference": application}, body={"resolution": "resolved"})
        assert status == expected
        if expected == 200:
            assert response["information_request"]["status"] == "resolved"

    client = app.test_client()
    assert client.get(f"/auth/onboarding/admin/organizations/{organization}/documents/{document_id}/download", query_string=scope).status_code == 401
    assert client.post(f"/auth/onboarding/admin/information-requests/{request_id}/resolve", query_string=scope, json={"resolution": "resolved"}).status_code == 401


def test_scoped_organization_verification_cannot_replace_independent_approval():
    from app_4_advanced_features import decide_onboarding_verification_review
    from models import UserAccount

    tenant, organization_id, _case, ref = _fixture()
    job = "verification-" + tenant
    owner = tenant + "-applicant"
    with SessionLocal() as session:
        organization = session.get(Organization, organization_id)
        organization.owner_user_id = owner
        session.get(OnboardingSubmission, "sub-" + tenant).requested_by_user_id = owner
        session.add(UserAccount(
            id=owner, tenant_id=tenant, username=owner, email=f"{owner}@example.test",
            attributes={"organization_id": organization_id, "email_verified": True,
                        "organization_verification": {"status": "review_required", "job_id": job}},
        ))
        session.commit()
    payload, status = _staff(routes.get_assisted_admin_application, ref, tenant=tenant)
    assert status == 200 and payload["application"]["organization_verification_review"] == {
        "job_id": job, "status": "review_required",
    }
    for scoped_ref, expected in (("PG-OTHER", 404), (ref, 200)):
        with app.test_request_context(
            "/", method="POST",
            query_string={"method": "ASSISTED", "application_reference": scoped_ref},
            json={"decision": "approve", "reason": "Synthetic approved evidence."},
            headers={"Idempotency-Key": "synthetic-verification-job"},
        ):
            g.user = User("staff", "staff", tenant, ["platform-admin"], ["manage:organizations"])
            response, status = decide_onboarding_verification_review.__wrapped__(job)
            assert status == expected
            if expected == 200:
                assert response.get_json()["status"] == "verified"
    with SessionLocal() as session:
        submission = session.get(OnboardingSubmission, "sub-" + tenant)
        assert submission.organization_verification_status == "VERIFIED"
        assert submission.application_status == "SUBMITTED"
        assert session.get(Organization, organization_id).status == "pending_approval"


def test_scoped_supplemental_request_requires_accepted_owner_and_independent_review():
    from datetime import datetime, timedelta, timezone
    import hashlib
    from models import OnboardingEvidenceDocument, OrganizationInvitation, UserAccount

    tenant, organization, case_id, ref = _fixture()
    owner = "supplemental-" + tenant
    invitation = "invitation-" + tenant
    scope = {"method": "ASSISTED", "application_reference": ref}
    required_type = "authorization_letter"
    ask = {"decision": "request_verification", "reason": "Provide a synthetic authorization letter.", "evidence_required": [required_type]}
    with SessionLocal() as session:
        session.get(Organization, organization).owner_user_id = owner
        session.get(OnboardingSubmission, "sub-" + tenant).requested_by_user_id = owner
        session.add(UserAccount(id=owner, tenant_id=tenant, username=owner, email=f"{owner}@example.test",
                                attributes={"email_verified": True}))
        session.commit()
    payload, status = _staff(routes.review_onboarding_application, ref, tenant=tenant, method="POST", query=scope, body=ask)
    assert status == 409 and payload["error"] == "assisted_application_owner_unconfirmed"
    with SessionLocal() as session:
        session.get(AssistedOnboardingCase, case_id).invitation_id = invitation
        now = datetime.now(timezone.utc)
        session.add(OrganizationInvitation(
            id=invitation, tenant_id=tenant, organization_id=organization, assisted_case_id=case_id,
            email=f"{owner}@example.test", role="admin", invitation_type="onboarding_admin", status="accepted",
            invited_by_user_id="test-preparer", accepted_by_user_id=owner, accepted_at=now,
            expires_at=now + timedelta(days=1), token_digest=hashlib.sha256(invitation.encode()).hexdigest(),
        ))
        session.commit()
    invalid = {**ask, "evidence_required": ["unknown-document"]}
    assert _staff(routes.review_onboarding_application, ref, tenant=tenant, method="POST", query=scope, body=invalid)[1] == 400
    assert _staff(routes.review_onboarding_application, ref, tenant=tenant, method="POST", query=scope, body=ask)[1] == 200
    payload, status = _staff(routes.get_assisted_admin_application, ref, tenant=tenant)
    verification = payload["application"]["supplemental_verification"]
    assert status == 200 and verification["status"] == "REQUESTED" and verification["requirements"] == [required_type]
    review_id = verification["id"]
    payload, status = _staff(routes.review_onboarding_application, ref, tenant=tenant, method="POST", query=scope, body=ask)
    assert status == 409 and payload["error"] == "further_verification_already_open"
    review = {"decision": "satisfied", "reason": "Synthetic evidence accepted."}
    assert _staff(routes.review_verification_request, review_id, tenant=tenant, method="POST", query=scope, body=review)[1] == 409
    with SessionLocal() as session:
        session.add(OnboardingEvidenceDocument(
            id="supplemental-doc-" + tenant, tenant_id=tenant, organization_id=organization, assisted_case_id=case_id,
            user_id=owner, document_type=required_type, file_name="synthetic.pdf", content_type="application/pdf",
            size_bytes=1, encrypted_content=encrypt_value("Zg=="), content_sha256=hashlib.sha256(b"f").hexdigest(),
        ))
        session.commit()
    for applicant, expected in (("wrong-applicant", 404), (owner, 202)):
        with app.test_request_context("/", method="POST", json={"verification_request_id": review_id}):
            g.user = User(applicant, applicant, tenant, [], [])
            assert routes.submit_application_verification.__wrapped__(ref)[1] == expected
    assert _staff(routes.review_verification_request, review_id, tenant="other", method="POST", query=scope, body=review)[1] == 404
    assert _staff(routes.review_verification_request, review_id, tenant=tenant, method="POST", query={**scope, "application_reference": "OTHER"}, body=review)[1] == 404
    with app.test_request_context("/", method="POST", query_string=scope, json=review):
        g.user = User("test-preparer", "test-preparer", tenant, ["platform-admin"], ["manage:all_tenants"])
        response, status = routes.review_verification_request.__wrapped__(review_id)
        assert status == 409 and response.get_json()["error"] == "reviewer_separation_of_duties"
    response, status = _staff(routes.review_verification_request, review_id, tenant=tenant, method="POST", query=scope, body=review)
    assert status == 200 and response["status"] == "SATISFIED"
    with SessionLocal() as session:
        assert session.get(OnboardingSubmission, "sub-" + tenant).application_status == "UNDER_REVIEW"
        assert session.get(Organization, organization).status != "active"
