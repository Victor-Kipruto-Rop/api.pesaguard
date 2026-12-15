from datetime import datetime, timedelta, timezone
from inspect import unwrap
from io import BytesIO
from types import SimpleNamespace
from uuid import uuid4

import pytest
from flask import g

import app_4_advanced_features as advanced
from models import (
    OnboardingEvidenceDocument,
    OnboardingSubmission,
    OnboardingVerificationRequest,
    Organization,
    UserAccount,
)
from pesaguard_backend_pipeline import onboarding_workflow_routes as workflow


@pytest.fixture
def scope(monkeypatch):
    monkeypatch.setenv("PESAGUARD_DOCUMENT_STORAGE", "database")
    suffix = uuid4().hex[:12]
    data = SimpleNamespace(
        user=f"applicant-{suffix}",
        tenant=f"tenant-{suffix}",
        org=f"org-{suffix}",
        submission=f"submission-{suffix}",
        reference=f"PG-{suffix.upper()}",
        request=f"verification-{suffix}",
    )
    with advanced.SessionLocal() as session:
        session.add(Organization(
            id=data.org, tenant_id=data.tenant, name="Evidence Workshop", slug=data.org,
            owner_user_id=data.user, status="pending_verification", settings={},
        ))
        session.add(UserAccount(
            id=data.user, username=data.user, tenant_id=data.tenant, email=f"{data.user}@example.test",
            attributes={"organization_id": data.org, "email_verified": True},
        ))
        session.add(OnboardingSubmission(
            id=data.submission, tenant_id=data.tenant, organization_id=data.org,
            requested_by_user_id=data.user, application_reference=data.reference,
            application_status="ACTION_REQUIRED", activation_workflow_id=f"approval-{suffix}",
            idempotency_key=f"idem-{suffix}", status="needs_information",
        ))
        session.add(OnboardingVerificationRequest(
            id=data.request, tenant_id=data.tenant, organization_id=data.org,
            submission_id=data.submission, decision_id=f"decision-{suffix}",
            requester_user_id="test-reviewer", status="REJECTED",
            requirements=["authorization_letter"], customer_message="Replace the unsigned letter.",
            reviewed_at=datetime.now(timezone.utc) - timedelta(minutes=2),
        ))
        session.commit()
    return data


def _upload(scope, *, include_scope=True, **overrides):
    data = {
        "document_type": "authorization_letter",
        "file": (BytesIO(b"%PDF-1.4\n%%EOF"), "test.pdf", "application/pdf"),
    }
    if include_scope:
        data.update(application_reference=scope.reference, verification_request_id=scope.request)
    data.update(overrides)
    with advanced.app.test_request_context(
        "/auth/onboarding/verification-documents", method="POST", data=data,
    ):
        g.user = SimpleNamespace(user_id=scope.user, tenant_id=scope.tenant)
        response, status = unwrap(advanced.upload_onboarding_verification_document)()
        return response.get_json(), status


def _submit(scope):
    with advanced.app.test_request_context(
        f"/auth/onboarding/applications/{scope.reference}/verification/submit",
        method="POST", json={"verification_request_id": scope.request},
    ):
        g.user = SimpleNamespace(user_id=scope.user, tenant_id=scope.tenant)
        response, status = unwrap(workflow.submit_application_verification)(scope.reference)
        return response.get_json(), status


def test_scoped_upload_rejects_incomplete_unrelated_and_stale_requests(scope):
    assert _upload(scope, verification_request_id="")[1] == 400
    assert _upload(scope, verification_request_id="different-request")[1] == 409
    assert _upload(scope, application_reference="PG-DIFFERENT")[1] == 409
    assert _upload(scope, document_type="kra_pin_certificate")[1] == 400
    with advanced.SessionLocal() as session:
        assert session.query(OnboardingEvidenceDocument).filter_by(tenant_id=scope.tenant).count() == 0


def test_old_application_reference_cannot_replace_current_evidence(scope):
    with advanced.SessionLocal() as session:
        session.add(OnboardingSubmission(
            id=f"{scope.submission}-new", tenant_id=scope.tenant, organization_id=scope.org,
            requested_by_user_id=scope.user, application_reference=f"{scope.reference}-new",
            application_status="ACTION_REQUIRED", activation_workflow_id="test-new-approval",
            idempotency_key="test-reapplication-marker", status="needs_information",
            created_at=datetime.now(timezone.utc) + timedelta(seconds=1),
        ))
        session.commit()
    assert _upload(scope)[1] == 409


def test_replace_for_active_request_then_submit_and_prevent_late_applicant_overwrite(scope):
    from sqlalchemy import select

    body, status = _upload(scope, include_scope=False)
    assert status == 201, body
    prior = body["document"]["id"]
    body, status = _upload(
        scope, file=(BytesIO(b"%PDF-1.4\n%replacement\n%%EOF"), "signed.pdf", "application/pdf"),
    )
    assert status == 201, body
    replacement = body["document"]["id"]
    assert replacement != prior
    assert body["document"]["version"] == 2
    assert body["document"]["organization_id"] == scope.org
    assert _submit(scope)[1] == 202
    assert _upload(scope)[1] == 409
    with advanced.SessionLocal() as session:
        assert session.get(OnboardingEvidenceDocument, prior).is_current is False
        assert session.get(OnboardingEvidenceDocument, replacement).is_current is True
        rows = session.scalars(select(OnboardingEvidenceDocument.id).filter_by(tenant_id=scope.tenant)).all()
        assert set(rows) == {prior, replacement}


def test_scoped_upload_never_uses_another_applicants_workspace(scope):
    other = SimpleNamespace(**vars(scope))
    other.user = f"{scope.user}-different"
    with advanced.SessionLocal() as session:
        session.add(UserAccount(
            id=other.user, username=other.user, tenant_id=other.tenant, email=f"{other.user}@example.test",
            attributes={"email_verified": True},
        ))
        session.commit()
    assert _upload(other)[1] == 409
    with advanced.SessionLocal() as session:
        assert session.query(OnboardingEvidenceDocument).filter_by(tenant_id=scope.tenant).count() == 0
