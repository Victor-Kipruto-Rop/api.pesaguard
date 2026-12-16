import hashlib
import re
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from io import BytesIO
from types import SimpleNamespace

import app_4_advanced_features as advanced_features
import onboarding_workflow_routes
import pytest
from action_audit import ActionAuditEntry
from app_4_advanced_features import SessionLocal, _totp_code, app
from auth_rbac import (
    AuthRBAC,
    RefreshTokenRecord,
    RefreshTokenRotationInProgress,
    User,
    _workspace_approval_is_granted,
    require_auth,
)
from communications.models import (
    CommunicationNotification,
    CommunicationOtpChallenge,
    CommunicationOutboxEntry,
)
from flask import g
from models import (
    AuditEvent,
    AssistedOnboardingCase,
    AssistedOnboardingContactActivity,
    AssistedOnboardingFollowUpTask,
    AssistedOnboardingSession,
    OnboardingApplicationDecision,
    OnboardingAgreementAcceptance,
    OnboardingAppeal,
    OnboardingEvidenceDocument,
    OnboardingInformationRequest,
    OnboardingInAppNotification,
    OnboardingSubmission,
    OnboardingSubmissionRevision,
    OnboardingTimelineEvent,
    OnboardingProvisioningJob,
    OnboardingProvisioningStep,
    OnboardingReapplication,
    OnboardingPartner,
    PartnerReferral,
    Organization,
    OrganizationApproval,
    OrganizationInvitation,
    OrganizationMembership,
    PasswordCredential,
    PasswordHistory,
    PasswordResetState,
    UserAccount,
    UserIdentity,
    UserSession,
)
from werkzeug.exceptions import BadRequest
from workspace_activation_fixtures import record_approval, seed_application, seed_provisioned_application

TEST_PASSWORD = "Tamarind-Cobalt-451!Quartz"


@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as client:
        yield client


@pytest.fixture(autouse=True)
def mock_transactional_email_delivery(monkeypatch):
    def accepted(**_kwargs):
        return SimpleNamespace(ok=True, message_id="mock-email", error_code=None, error_reason=None)

    for limiter in advanced_features._LOGIN_PROTECTION_LIMITERS.values():
        monkeypatch.setattr(limiter, "fail_closed", False)

    for mailer_name in (
        "send_verification_otp_email",
        "send_resend_otp_email",
        "send_password_reset_otp_email",
        "send_login_security_otp_email",
        "send_welcome_onboarding_email",
        "send_new_login_detected_email",
        "send_password_changed_email",
        "send_credentials_changed_email",
        "send_excess_otp_attempts_email",
    ):
        monkeypatch.setattr(advanced_features, mailer_name, accepted)


def _clean_user_email(email: str, tenant_id: str = "test-tenant"):
    with SessionLocal() as session:
        session.query(CommunicationOtpChallenge).filter_by(
            recipient=email,
            tenant_id=tenant_id,
        ).delete(synchronize_session=False)
        session.query(UserIdentity).filter_by(email=email, tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).delete(synchronize_session=False)
        session.commit()


def test_onboarding_accepts_tax_identifier_as_unverified_text():
    assert advanced_features._validate_onboarding_data({
        "tax_identifier": "tax-reference / pending",
    }) is None


def test_onboarding_document_requirements_are_configurable_by_organization_type(monkeypatch):
    import json

    monkeypatch.delenv("PESAGUARD_ONBOARDING_DOCUMENT_REQUIREMENTS", raising=False)
    assert advanced_features._required_onboarding_documents({
        "organization_type": "SACCO",
        "license_sector": "not_applicable",
    }) == {
        "certificate_of_incorporation",
        "beneficial_ownership_disclosure",
        "kra_pin_certificate",
        "authorized_signatory_id",
    }

    monkeypatch.setenv(
        "PESAGUARD_ONBOARDING_DOCUMENT_REQUIREMENTS",
        json.dumps({
            "SACCO": ["certificate_of_incorporation"],
            "MERCHANT": ["bank_settlement_proof"],
            "DEFAULT": ["kra_pin_certificate"],
        }),
    )
    assert advanced_features._required_onboarding_documents({
        "organization_type": "sacco",
        "license_sector": "not_applicable",
        "submitter_is_director": True,
    }) == {"certificate_of_incorporation"}
    assert advanced_features._required_onboarding_documents({
        "organization_type": "MERCHANT",
        "license_sector": "regulated",
        "submitter_is_director": False,
    }) == {
        "bank_settlement_proof",
        "regulatory_license",
        "authorization_letter",
    }
    assert advanced_features._required_onboarding_documents({
        "organization_type": "OTHER",
        "license_sector": "not_applicable",
    }) == {"kra_pin_certificate"}

    monkeypatch.setenv("PESAGUARD_ONBOARDING_DOCUMENT_REQUIREMENTS", '{"SACCO": ["unknown"]}')
    with pytest.raises(ValueError, match="unsupported document type"):
        advanced_features._required_onboarding_documents({"organization_type": "SACCO"})


def test_supported_onboarding_methods(client):
    assert onboarding_workflow_routes.METHODS == {"SELF_SERVICE", "ASSISTED"}
    assert advanced_features._onboarding_method_from_attributes({
        "onboarding_method": "PARTNER_REFERRAL",
    }) == "SELF_SERVICE"
    assert advanced_features._onboarding_method_from_attributes({
        "onboarding_method": "INVITATION",
    }) == "SELF_SERVICE"
    assert advanced_features._onboarding_method_from_attributes({
        "onboarding_method": "ADMIN_PROVISIONED",
    }) == "ASSISTED"
    assert client.post("/auth/onboarding/admin/organizations", json={
        "method": "INVITATION",
        "organization_name": "Unsupported path",
        "administrator_email": "admin@example.com",
    }).status_code == 404



def test_mfa_enrollment_is_optional_unless_administrator_enforcement_is_explicit(monkeypatch):
    account = SimpleNamespace(tenant_id="test-tenant", roles=["owner"])
    monkeypatch.setattr(
        advanced_features,
        "_mfa_policy_for_tenant",
        lambda _tenant_id: {"required_for_roles": ["admin", "owner", "org-admin"]},
    )
    monkeypatch.delenv("PESAGUARD_MFA_ADMIN_ENFORCED", raising=False)
    assert advanced_features._mfa_is_required(account) is False

    monkeypatch.setenv("PESAGUARD_MFA_ADMIN_ENFORCED", "1")
    assert advanced_features._mfa_is_required(account) is True


def test_webauthn_production_requires_explicit_https_origin(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    monkeypatch.setenv("PESAGUARD_ENV", "production")
    monkeypatch.delenv("PESAGUARD_WEBAUTHN_ORIGIN", raising=False)

    with app.test_request_context(base_url="https://untrusted.example"):
        with pytest.raises(ValueError, match="must be configured in production"):
            advanced_features._webauthn_settings()


def test_auth_http_errors_hide_internal_diagnostics(client):
    with app.test_request_context("/auth/login"):
        response, status_code = advanced_features.handle_http_exception(
            BadRequest(description="CORS failure at https://internal.example/private.py"),
        )

    assert status_code == 400
    assert response.get_json()["message"] == "Some information is missing or invalid. Review the required fields and try again."
    assert "CORS" not in response.get_data(as_text=True)
    assert "internal.example" not in response.get_data(as_text=True)


def test_auth_preflight_allows_production_app_origin(client, monkeypatch):
    monkeypatch.setenv(
        "PESAGUARD_CORS_ALLOWED_ORIGINS",
        "https://app.pesaguard.co.ke",
    )

    response = client.options(
        "/auth/login",
        headers={
            "Origin": "https://app.pesaguard.co.ke",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )

    assert response.status_code == 200
    assert response.headers["Access-Control-Allow-Origin"] == "https://app.pesaguard.co.ke"
    assert response.headers["Access-Control-Allow-Credentials"] == "true"


def test_sign_in_options_supports_dashboard_get_contract(client):
    response = client.get("/auth/sign-in/options")

    assert response.status_code == 200
    assert response.get_json()["password_enabled"] is True
    assert response.get_json()["sso_providers"] == []
    assert response.get_json()["sso_exchange_available"] is False


def test_refresh_cookie_is_http_only_secure_and_shared_by_production_subdomains(monkeypatch):
    monkeypatch.delenv("PESAGUARD_COOKIE_DOMAIN", raising=False)
    monkeypatch.delenv("PESAGUARD_REFRESH_COOKIE_SECURE", raising=False)

    with app.test_request_context("/", base_url="https://api.pesaguard.co.ke"):
        response = app.response_class()
        advanced_features._set_auth_refresh_cookie(response, "rotated-refresh-token")

    cookie = response.headers["Set-Cookie"]
    assert "pesaguard_refresh_token=rotated-refresh-token" in cookie
    assert "Domain=pesaguard.co.ke" in cookie
    assert "Path=/" in cookie
    assert "HttpOnly" in cookie
    assert "Secure" in cookie
    assert "SameSite=Lax" in cookie


def test_access_session_cookie_uses_production_security_attributes(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    monkeypatch.delenv("PESAGUARD_COOKIE_DOMAIN", raising=False)

    with app.test_request_context("/", base_url="https://api.pesaguard.co.ke"):
        response = app.response_class()
        advanced_features._set_auth_session_cookie(response, "short-lived-access-token")

    cookie = response.headers["Set-Cookie"]
    assert "pesaguard_session=short-lived-access-token" in cookie
    assert "Domain=pesaguard.co.ke" in cookie
    assert "Path=/" in cookie
    assert "HttpOnly" in cookie
    assert "Secure" in cookie
    assert "SameSite=Lax" in cookie


def test_auth_cors_preflight_allows_credentials_only_for_configured_app_origin(client, monkeypatch):
    monkeypatch.setenv("PESAGUARD_CORS_ALLOWED_ORIGINS", "https://app.pesaguard.co.ke")

    response = client.options(
        "/auth/refresh",
        headers={
            "Origin": "https://app.pesaguard.co.ke",
            "Access-Control-Request-Method": "POST",
        },
    )

    assert response.headers["Access-Control-Allow-Origin"] == "https://app.pesaguard.co.ke"
    assert response.headers["Access-Control-Allow-Credentials"] == "true"
    assert response.headers["Access-Control-Allow-Origin"] != "*"


def test_refresh_cookie_is_host_only_and_not_secure_on_local_http(monkeypatch):
    monkeypatch.delenv("PESAGUARD_COOKIE_DOMAIN", raising=False)
    monkeypatch.delenv("PESAGUARD_REFRESH_COOKIE_SECURE", raising=False)

    with app.test_request_context("/", base_url="http://127.0.0.1:5001"):
        response = app.response_class()
        advanced_features._set_auth_refresh_cookie(response, "local-refresh-token")

    cookie = response.headers["Set-Cookie"]
    assert "Domain=" not in cookie
    assert "Secure" not in cookie
    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie


def test_refresh_without_a_token_is_classified_as_an_expired_session(client):
    response = client.post("/auth/refresh", json={})

    assert response.status_code == 401
    assert response.get_json()["error"]["code"] == "session_expired"


def test_refresh_cookie_takes_precedence_over_a_stale_request_body_token(client):
    email = f"refresh-cookie-{uuid.uuid4().hex}@example.com"
    tenant_id = f"refresh-cookie-{uuid.uuid4().hex[:8]}"
    device_id = f"refresh-device-{uuid.uuid4().hex[:8]}"
    registration = client.post(
        "/auth/register",
        json={"username": "refresh-cookie", "email": email, "password": TEST_PASSWORD, "tenant_id": tenant_id},
    )
    assert registration.status_code == 201
    assert client.post(
        "/auth/verify-email",
        json={"email": email, "token": registration.get_json()["verification_token"], "tenant_id": tenant_id},
    ).status_code == 200
    login = client.post(
        "/auth/login",
        json={"username": email, "password": TEST_PASSWORD, "tenant_id": tenant_id, "device_id": device_id},
    )
    assert login.status_code == 200
    stale_body_token = client.get_cookie("pesaguard_refresh_token").value
    rotated = AuthRBAC.rotate_refresh_token(stale_body_token, device_id=device_id)
    assert rotated is not None
    _, current_cookie_token = rotated
    client.set_cookie("pesaguard_refresh_token", current_cookie_token)

    response = client.post(
        "/auth/refresh",
        json={"refresh_token": stale_body_token},
    )

    assert response.status_code == 200, response.get_data(as_text=True)
    assert "refresh_token" not in response.get_json()
    rotated_cookie = client.get_cookie("pesaguard_refresh_token").value
    assert rotated_cookie != current_cookie_token
    assert AuthRBAC.verify_refresh_token(rotated_cookie) is not None

    user_id = login.get_json()["user"]["id"]
    with SessionLocal() as session:
        session.query(RefreshTokenRecord).filter_by(user_id=user_id, tenant_id=tenant_id).delete(
            synchronize_session=False
        )
        session.query(UserSession).filter_by(user_id=user_id, tenant_id=tenant_id).delete(
            synchronize_session=False
        )
        session.query(PasswordResetState).filter_by(user_id=user_id, tenant_id=tenant_id).delete(
            synchronize_session=False
        )
        session.query(PasswordHistory).filter_by(user_id=user_id, tenant_id=tenant_id).delete(
            synchronize_session=False
        )
        session.query(PasswordCredential).filter_by(user_id=user_id, tenant_id=tenant_id).delete(
            synchronize_session=False
        )
        session.query(UserIdentity).filter_by(user_id=user_id, tenant_id=tenant_id).delete(
            synchronize_session=False
        )
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).one()
        session.delete(account)
        session.commit()


def test_webauthn_uses_configured_origin_and_rp_id(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    monkeypatch.setenv("PESAGUARD_ENV", "production")
    monkeypatch.setenv("PESAGUARD_WEBAUTHN_ORIGIN", "https://developers.example.com")
    monkeypatch.setenv("PESAGUARD_WEBAUTHN_RP_ID", "example.com")
    monkeypatch.setenv("PESAGUARD_WEBAUTHN_RP_NAME", "PesaGuard Portal")

    with app.test_request_context(base_url="https://attacker.example"):
        assert advanced_features._webauthn_settings() == (
            "example.com",
            "PesaGuard Portal",
            "https://developers.example.com",
        )


def test_webauthn_rejects_http_origin_in_production(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    monkeypatch.setenv("PESAGUARD_ENV", "production")
    monkeypatch.setenv("PESAGUARD_WEBAUTHN_ORIGIN", "http://developers.example.com")
    monkeypatch.setenv("PESAGUARD_WEBAUTHN_RP_ID", "example.com")

    with app.test_request_context(base_url="https://developers.example.com"):
        with pytest.raises(ValueError, match="must use HTTPS"):
            advanced_features._webauthn_settings()


def test_uncompleted_user_is_limited_to_onboarding_endpoints():
    @require_auth()
    def protected_resource():
        return {"ok": True}, 200

    principal = User(
        "onboarding-user",
        "onboarding-user",
        "test-tenant",
        ["operator"],
        [],
        email_verified=True,
        onboarding_completed=False,
    )

    with app.test_request_context("/api/v1/dashboard", headers={"Authorization": "Bearer test"}):
        g.user = principal
        denied_response, denied_status = protected_resource()
    assert denied_status == 403
    assert denied_response.get_json()["code"] == "ONBOARDING_REQUIRED"

    with app.test_request_context(
        "/api/v1/auth/onboarding/progress",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = principal
        allowed_response, allowed_status = protected_resource()
    assert allowed_status == 200
    assert allowed_response == {"ok": True}
    with app.test_request_context(
        "/api/v1/auth/mfa/enroll",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = principal
        allowed_response, allowed_status = protected_resource()
    assert allowed_status == 200
    assert allowed_response == {"ok": True}


def test_unverified_user_is_limited_to_verification_endpoints():
    @require_auth()
    def protected_resource():
        return {"ok": True}, 200

    principal = User(
        "unverified-user",
        "unverified-user",
        "test-tenant",
        ["operator"],
        [],
        email_verified=False,
        onboarding_completed=False,
    )
    with app.test_request_context("/api/v1/dashboard", headers={"Authorization": "Bearer test"}):
        g.user = principal
        denied_response, denied_status = protected_resource()
    assert denied_status == 403
    assert denied_response.get_json()["code"] == "EMAIL_VERIFICATION_REQUIRED"


def test_unapproved_user_cannot_access_dashboard_after_email_and_onboarding_completion(monkeypatch):
    @require_auth()
    def protected_resource():
        return {"ok": True}, 200

    principal = User(
        "pending-approval-user",
        "pending-approval-user",
        "pending-approval-tenant",
        ["operator"],
        [],
        email_verified=True,
        onboarding_completed=True,
    )
    monkeypatch.setattr(
        "auth_rbac._workspace_approval_is_granted",
        lambda _user: False,
    )
    monkeypatch.setattr(
        "auth_rbac._organization_lifecycle_restricts_access",
        lambda _user: False,
    )

    with app.test_request_context(
        "/api/v1/dashboard",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = principal
        denied_response, denied_status = protected_resource()

    assert denied_status == 403
    assert denied_response.get_json()["code"] == "ACCOUNT_PENDING_APPROVAL"
    assert denied_response.get_json()["next"] == "/onboarding/status"

    with app.test_request_context(
        "/api/v1/auth/onboarding/status",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = principal
        status_response, status_code = protected_resource()

    assert status_code == 200
    assert status_response == {"ok": True}


def test_platform_admin_is_not_blocked_by_customer_workspace_approval(monkeypatch):
    @require_auth()
    def protected_resource():
        return {"ok": True}, 200

    principal = User(
        "platform-admin",
        "platform-admin",
        "platform-tenant",
        ["platform-admin"],
        ["manage:all_tenants"],
        email_verified=True,
        onboarding_completed=True,
    )
    monkeypatch.setattr(
        "auth_rbac._workspace_approval_is_granted",
        lambda _user: (_ for _ in ()).throw(AssertionError("admin approval lookup must be bypassed")),
    )
    monkeypatch.setattr(
        "auth_rbac._organization_lifecycle_restricts_access",
        lambda _user: False,
    )

    with app.test_request_context(
        "/api/v1/dashboard",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = principal
        response, status_code = protected_resource()

    assert status_code == 200
    assert response == {"ok": True}


def test_workspace_approval_requires_admin_activation_and_active_membership():
    suffix = uuid.uuid4().hex[:12]
    tenant_id = f"approval-gate-{suffix}"
    user_id = f"approval-user-{suffix}"
    organization_id = f"approval-org-{suffix}"
    submission_id = f"approval-submission-{suffix}"
    now = datetime.now(UTC)
    principal = User(
        user_id,
        f"approval-user-{suffix}",
        tenant_id,
        ["owner"],
        [],
        email_verified=True,
        onboarding_completed=True,
    )

    try:
        with SessionLocal() as session:
            session.add_all([
                Organization(
                    id=organization_id,
                    tenant_id=tenant_id,
                    name="Approval Gate Test Organization",
                    slug=f"approval-gate-{suffix}",
                    owner_user_id=user_id,
                    status="active",
                    settings={},
                    created_at=now,
                    updated_at=now,
                ),
                UserAccount(
                    id=user_id,
                    tenant_id=tenant_id,
                    username=f"approval-user-{suffix}",
                    email=f"approval-user-{suffix}@example.invalid",
                    status="active",
                    roles=["owner"],
                    attributes={
                        "email_verified": True,
                        "onboarding_completed": True,
                        "organization_id": organization_id,
                    },
                ),
                OrganizationMembership(
                    id=f"approval-membership-{suffix}",
                    tenant_id=tenant_id,
                    user_id=user_id,
                    organization_id=organization_id,
                    role="owner",
                    active=True,
                ),
                OnboardingSubmission(
                    id=submission_id,
                    tenant_id=tenant_id,
                    organization_id=organization_id,
                    requested_by_user_id=user_id,
                    application_reference=f"PG-{suffix.upper()}",
                    onboarding_method="SELF_SERVICE",
                    application_status="SUBMITTED",
                    current_step="review",
                    organization_verification_status="SUBMITTED",
                    provisioning_status="NOT_STARTED",
                    integration_status="NOT_CONFIGURED",
                    review_status="submitted",
                    activation_workflow_id=f"approval-workflow-{suffix}",
                    idempotency_key=f"approval-idempotency-{suffix}",
                    status="submitted",
                    submitted_at=now,
                    created_at=now,
                    updated_at=now,
                ),
            ])
            session.commit()

        assert _workspace_approval_is_granted(principal) is False

        # A settings marker is not a substitute for canonical staff approval.
        with SessionLocal() as session:
            organization = session.query(Organization).filter_by(
                id=organization_id,
                tenant_id=tenant_id,
            ).one()
            organization.settings = {
                "activation": {
                    "status": "ACTIVE",
                    "activated_by_user_id": f"admin-{suffix}",
                },
            }
            session.commit()
        assert _workspace_approval_is_granted(principal) is False

        with SessionLocal() as session:
            organization = session.query(Organization).filter_by(
                id=organization_id,
                tenant_id=tenant_id,
            ).one()
            organization.settings = {}
            submission = session.query(OnboardingSubmission).filter_by(
                id=submission_id,
                tenant_id=tenant_id,
            ).one()
            submission.application_status = "ACTIVE"
            submission.provisioning_status = "ACTIVE"
            submission.organization_verification_status = "VERIFIED"
            session.commit()
        assert _workspace_approval_is_granted(principal) is False

        with SessionLocal() as session:
            submission = session.get(OnboardingSubmission, submission_id)
            record_approval(session, submission)
            session.commit()
        assert _workspace_approval_is_granted(principal) is True

        with SessionLocal() as session:
            membership = session.query(OrganizationMembership).filter_by(
                tenant_id=tenant_id,
                user_id=user_id,
                organization_id=organization_id,
            ).one()
            membership.active = False
            session.commit()
        assert _workspace_approval_is_granted(principal) is False
    finally:
        with SessionLocal() as session:
            session.query(OnboardingApplicationDecision).filter_by(
                submission_id=submission_id, tenant_id=tenant_id,
            ).delete()
            session.query(OnboardingSubmission).filter_by(
                id=submission_id,
                tenant_id=tenant_id,
            ).delete()
            session.query(OrganizationMembership).filter_by(
                tenant_id=tenant_id,
                user_id=user_id,
            ).delete()
            session.query(Organization).filter_by(
                id=organization_id,
                tenant_id=tenant_id,
            ).delete()
            session.query(UserAccount).filter_by(
                id=user_id,
                tenant_id=tenant_id,
            ).delete()
            session.commit()


def test_workspace_approval_gate_recognizes_platform_admin_role(monkeypatch):
    principal = User(
        "platform-admin-approval",
        "platform-admin-approval",
        "platform-admin-tenant",
        ["platform-admin"],
        [],
        email_verified=True,
        onboarding_completed=False,
    )
    monkeypatch.setattr(
        "auth_rbac.AuthRBAC.check_permission",
        classmethod(lambda _cls, _user, permission: permission == "manage:all_tenants"),
    )

    assert _workspace_approval_is_granted(principal) is True


def test_access_resolution_keeps_unapproved_owner_on_status_until_admin_activation():
    suffix = uuid.uuid4().hex[:12]
    tenant_id = f"access-resolution-{suffix}"
    user_id = f"access-owner-{suffix}"
    organization_id = f"access-org-{suffix}"
    now = datetime.now(UTC)
    applicant = User(
        user_id,
        f"access-owner-{suffix}",
        tenant_id,
        ["owner"],
        [],
        email_verified=True,
        onboarding_completed=True,
        organization_id=organization_id,
    )

    try:
        with SessionLocal() as session:
            session.add_all([
                Organization(
                    id=organization_id,
                    tenant_id=tenant_id,
                    name="Pending Approval Workspace",
                    slug=f"pending-approval-{suffix}",
                    owner_user_id=user_id,
                    status="active",
                    settings={},
                    created_at=now,
                    updated_at=now,
                ),
                UserAccount(
                    id=user_id,
                    tenant_id=tenant_id,
                    username=f"access-owner-{suffix}",
                    email=f"access-owner-{suffix}@example.invalid",
                    status="active",
                    roles=["owner"],
                    attributes={
                        "email_verified": True,
                        "onboarding_completed": True,
                        "organization_id": organization_id,
                    },
                ),
                OrganizationMembership(
                    id=f"access-membership-{suffix}",
                    tenant_id=tenant_id,
                    user_id=user_id,
                    organization_id=organization_id,
                    role="owner",
                    active=True,
                ),
            ])
            session.commit()

        with app.test_request_context(
            "/auth/onboarding/access-resolution",
            method="GET",
            headers={"Authorization": "Bearer test"},
        ):
            g.user = applicant
            response = onboarding_workflow_routes.resolve_onboarding_access()
            body = response[0].get_json() if isinstance(response, tuple) else response.get_json()
            assert body["destination"] == "pending_admin_approval"
            assert body["code"] == "ADMIN_APPROVAL_REQUIRED"

        with SessionLocal() as session:
            organization = session.query(Organization).filter_by(
                id=organization_id,
                tenant_id=tenant_id,
            ).one()
            organization.settings = {
                "activation": {
                    "status": "ACTIVE",
                    "activated_by_user_id": f"reviewer-{suffix}",
                },
            }
            session.commit()

        with app.test_request_context(
            "/auth/onboarding/access-resolution",
            method="GET",
            headers={"Authorization": "Bearer test"},
        ):
            g.user = applicant
            response = onboarding_workflow_routes.resolve_onboarding_access()
            body = response[0].get_json() if isinstance(response, tuple) else response.get_json()
            assert body["destination"] == "pending_admin_approval"

        with SessionLocal() as session:
            seed_provisioned_application(session, tenant_id, organization_id, user_id)
            session.commit()
        with app.test_request_context(
            "/auth/onboarding/access-resolution",
            method="GET",
            headers={"Authorization": "Bearer test"},
        ):
            g.user = applicant
            response = onboarding_workflow_routes.resolve_onboarding_access()
            body = response[0].get_json() if isinstance(response, tuple) else response.get_json()
            assert body["destination"] == "dashboard"
            assert body["code"] == "ACTIVE"
    finally:
        with SessionLocal() as session:
            session.query(OnboardingApplicationDecision).filter_by(tenant_id=tenant_id, organization_id=organization_id).delete()
            session.query(OnboardingSubmission).filter_by(tenant_id=tenant_id, organization_id=organization_id).delete()
            session.query(OrganizationApproval).filter_by(tenant_id=tenant_id, organization_id=organization_id).delete()
            session.query(OrganizationMembership).filter_by(
                tenant_id=tenant_id,
                user_id=user_id,
            ).delete()
            session.query(Organization).filter_by(
                id=organization_id,
                tenant_id=tenant_id,
            ).delete()
            session.query(UserAccount).filter_by(
                id=user_id,
                tenant_id=tenant_id,
            ).delete()
            session.commit()


def test_onboarding_progress_validation_logs_only_safe_metadata(client, caplog):
    email = f"onboarding-validation-{uuid.uuid4().hex}@example.com"
    tenant_id = f"onboarding-validation-{uuid.uuid4().hex[:8]}"
    username = f"onboarding-validation-{uuid.uuid4().hex[:12]}"
    registration = client.post(
        "/auth/register",
        json={
            "username": username,
            "email": email,
            "password": TEST_PASSWORD,
            "tenant_id": tenant_id,
            "first_name": "Onboarding",
            "last_name": "Tester",
            "display_name": "Onboarding Tester",
            "phone": "+254700000001",
        },
    )
    assert registration.status_code == 201
    verified = client.post(
        "/auth/verify-email",
        json={
            "email": email,
            "token": registration.get_json()["verification_token"],
            "tenant_id": tenant_id,
        },
    )
    assert verified.status_code == 200
    login = client.post(
        "/auth/login",
        json={"username": email, "password": TEST_PASSWORD, "tenant_id": tenant_id},
    )
    assert login.status_code == 200

    saved = client.post(
        "/auth/onboarding/progress",
        headers={"Authorization": f"Bearer {login.get_json()['access_token']}"},
        json={
            "current_step": "verification",
            "data": {"submitter_is_director": True},
        },
    )
    assert saved.status_code == 200, saved.get_data(as_text=True)

    skipped_sources = client.post(
        "/auth/onboarding/progress",
        headers={"Authorization": f"Bearer {login.get_json()['access_token']}"},
        json={"current_step": "security", "data": {}},
    )
    assert skipped_sources.status_code == 200, skipped_sources.get_data(as_text=True)
    resumed = client.get(
        "/auth/onboarding",
        headers={"Authorization": f"Bearer {login.get_json()['access_token']}"},
    )
    assert resumed.status_code == 200
    assert resumed.get_json()["current_step"] == "review"

    caplog.set_level("INFO", logger="pesaguard.advanced_features")
    caplog.clear()
    request_id = "onboarding-validation-test"
    invalid = client.post(
        "/auth/onboarding/progress",
        headers={
            "Authorization": f"Bearer {login.get_json()['access_token']}",
            "X-Request-ID": request_id,
        },
        json={
            "current_step": "organization",
            "data": {"business_website": "javascript:alert(1)"},
        },
    )
    assert invalid.status_code == 400
    assert invalid.get_json()["error"]["details"]["field"] == "business_website"
    rejection_logs = [
        record.getMessage()
        for record in caplog.records
        if record.name == "pesaguard.advanced_features"
    ]
    assert rejection_logs == [
        "Onboarding progress rejected "
        f"(request_id={request_id}, code=invalid_onboarding_data, field=business_website)."
    ]
    assert "javascript:alert(1)" not in caplog.text


def test_assigned_representative_can_prepare_safe_applicant_draft_with_attribution():
    from pesaguard_backend_pipeline.data_protection import decrypt_value, encrypt_value

    tenant_id = f"assisted-draft-{uuid.uuid4().hex[:8]}"
    organization_id = f"org-{uuid.uuid4().hex[:12]}"
    case_id = f"assist-{uuid.uuid4().hex[:12]}"
    applicant_id = f"applicant-{uuid.uuid4().hex[:12]}"
    representative_id = f"operator-{uuid.uuid4().hex[:12]}"
    unassigned_representative_id = f"operator-{uuid.uuid4().hex[:12]}"
    now = datetime.now(UTC)
    applicant_data = {
        "organization_name": "Draft Business",
        "organization_type": "limited_company",
        "registration_number": "",
        "business_email": "business@example.com",
        "contact_phone": "+254700000002",
        "workspace_name": "Draft Business",
        "workspace_slug": "draft-business",
        "verification_people": [{
            "name": "Applicant Person",
            "id_type": "national_id",
            "id_number": "PRIVATE-ID-1234",
            "role": "director",
            "email": "business@example.com",
            "phone": "+254700000002",
        }],
        "mpesa_configuration_draft": {
            "consumer_secret": "PRIVATE-DARAJA-SECRET",
        },
    }
    with SessionLocal() as session:
        session.add_all([
            Organization(
                id=organization_id,
                tenant_id=tenant_id,
                name="Draft Business",
                slug="draft-business",
                owner_user_id=applicant_id,
                onboarding_method="ASSISTED",
                status="draft",
                settings={"onboarding_state": {"current_step": "organization"}},
            ),
            UserAccount(
                id=applicant_id,
                tenant_id=tenant_id,
                username="Applicant",
                email="business@example.com",
                status="active",
                roles=["owner"],
                attributes={
                    "email_verified": True,
                    "onboarding_method": "ASSISTED",
                    "organization_id": organization_id,
                    "assisted_case_id": case_id,
                    "onboarding_data": encrypt_value(applicant_data),
                },
            ),
            UserAccount(
                id=representative_id,
                tenant_id=tenant_id,
                username="Representative",
                status="active",
                roles=["operator"],
                attributes={},
            ),
            UserAccount(
                id=unassigned_representative_id,
                tenant_id=tenant_id,
                username="Unassigned Representative",
                status="active",
                roles=["operator"],
                attributes={},
            ),
            AssistedOnboardingCase(
                id=case_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
                assigned_to_user_id=representative_id,
                created_by_user_id=f"manager-{uuid.uuid4().hex[:8]}",
                status="in_progress",
                encrypted_details=encrypt_value({}),
                created_at=now,
                updated_at=now,
            ),
        ])
        session.commit()

    representative = User(
        user_id=representative_id,
        username="Representative",
        tenant_id=tenant_id,
        roles=["operator"],
        permissions=[],
    )
    with app.test_request_context(
        f"/auth/onboarding/representative-draft/{case_id}",
        method="GET",
    ):
        g.user = representative
        draft_response, draft_status = (
            advanced_features.get_representative_assisted_onboarding_draft.__wrapped__(
                case_id,
            )
        )
    assert draft_status == 200
    draft_payload = draft_response.get_json()
    assert draft_payload["onboarding_data"]["organization_name"] == "Draft Business"
    assert "id_number" not in draft_payload["onboarding_data"]["verification_people"][0]
    assert "mpesa_configuration_draft" not in draft_payload["onboarding_data"]
    assert "PRIVATE-ID-1234" not in str(draft_payload)
    assert "PRIVATE-DARAJA-SECRET" not in str(draft_payload)

    unassigned_representative = User(
        user_id=unassigned_representative_id,
        username="Unassigned Representative",
        tenant_id=tenant_id,
        roles=["operator"],
        permissions=[],
    )
    with app.test_request_context(
        f"/auth/onboarding/representative-draft/{case_id}",
        method="GET",
    ):
        g.user = unassigned_representative
        forbidden_draft, forbidden_draft_status = (
            advanced_features.get_representative_assisted_onboarding_draft.__wrapped__(
                case_id,
            )
        )
    assert forbidden_draft_status == 404
    assert forbidden_draft.get_json()["error"]["code"] == "assisted_case_not_found"

    with app.test_request_context(
        "/auth/onboarding/progress",
        method="POST",
        json={
            "current_step": "sources",
            "assisted_case_id": case_id,
            "data": {"mpesa_configuration_draft": {"consumer_secret": "NOT-ALLOWED"}},
        },
    ):
        g.user = unassigned_representative
        forbidden_save, forbidden_save_status = advanced_features.save_onboarding_progress.__wrapped__()
    assert forbidden_save_status == 403
    assert forbidden_save.get_json()["error"]["code"] == "assisted_representative_step_not_allowed"

    with app.test_request_context(
        "/auth/onboarding/progress",
        method="POST",
        json={
            "current_step": "sources",
            "assisted_case_id": case_id,
            "data": {"mpesa_configuration_draft": {"consumer_secret": "NOT-ALLOWED"}},
        },
    ):
        g.user = representative
        blocked_save, blocked_save_status = advanced_features.save_onboarding_progress.__wrapped__()
    assert blocked_save_status == 403
    assert blocked_save.get_json()["error"]["code"] == "assisted_representative_step_not_allowed"

    with app.test_request_context(
        "/auth/onboarding/progress",
        method="POST",
        json={
            "current_step": "sources",
            "assisted_case_id": case_id,
            "data": {
                "use_cases": ["online_payments"],
                "monthly_volume": "Business estimate: 500-1000",
            },
        },
    ):
        g.user = representative
        prepared_sources, prepared_sources_status = advanced_features.save_onboarding_progress.__wrapped__()
    assert prepared_sources_status == 200
    assert prepared_sources.get_json()["data"]["use_cases"] == ["online_payments"]
    assert prepared_sources.get_json()["data"]["monthly_volume"] == "Business estimate: 500-1000"

    with app.test_request_context(
        "/auth/onboarding/progress",
        method="POST",
        json={
            "current_step": "organization",
            "assisted_case_id": case_id,
            "data": {"organization_name": "Updated Draft Business"},
        },
    ):
        g.user = representative
        save_response, save_status = advanced_features.save_onboarding_progress.__wrapped__()
    assert save_status == 200
    assert save_response.get_json()["data"]["organization_name"] == "Updated Draft Business"

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(
            id=applicant_id,
            tenant_id=tenant_id,
        ).one()
        stored_data = decrypt_value(account.attributes["onboarding_data"])
        provenance = account.attributes["onboarding_field_provenance"]["organization_name"]
        assert stored_data["organization_name"] == "Updated Draft Business"
        assert stored_data["use_cases"] == ["online_payments"]
        assert stored_data["monthly_volume"] == "Business estimate: 500-1000"
        assert account.attributes["onboarding_field_provenance"]["use_cases"]["entry_method"] == "representative"
        assert provenance == {
            "actor_user_id": representative_id,
            "entry_method": "representative",
            "entered_at": provenance["entered_at"],
            "business_confirmed": False,
        }
        events = session.query(OnboardingTimelineEvent).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            event_type="onboarding_step_saved",
        ).all()
        assert len(events) == 2
        assert all(event.actor_user_id == representative_id for event in events)
        assert {tuple(event.details["changed_fields"]) for event in events} == {
            ("organization_name",),
            ("monthly_volume", "use_cases"),
        }
        session.query(OnboardingTimelineEvent).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).delete(synchronize_session=False)
        session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).delete(synchronize_session=False)
        session.query(AssistedOnboardingCase).filter_by(
            tenant_id=tenant_id,
            id=case_id,
        ).delete(synchronize_session=False)
        session.query(UserAccount).filter_by(
            tenant_id=tenant_id,
            id=representative_id,
        ).delete(synchronize_session=False)
        session.query(UserAccount).filter_by(
            tenant_id=tenant_id,
            id=unassigned_representative_id,
        ).delete(synchronize_session=False)
        session.query(UserAccount).filter_by(
            tenant_id=tenant_id,
            id=applicant_id,
        ).delete(synchronize_session=False)
        session.query(Organization).filter_by(
            tenant_id=tenant_id,
            id=organization_id,
        ).delete(synchronize_session=False)
        session.commit()


def test_fresh_onboarding_status_and_legacy_welcome_attention_are_normalized(client):
    email = f"onboarding-welcome-{uuid.uuid4().hex}@example.com"
    tenant_id = f"onboarding-welcome-{uuid.uuid4().hex[:8]}"
    username = f"onboarding-welcome-{uuid.uuid4().hex[:12]}"
    registration = client.post(
        "/auth/register",
        json={
            "username": username,
            "email": email,
            "password": TEST_PASSWORD,
            "tenant_id": tenant_id,
            "first_name": "Welcome",
            "last_name": "Tester",
            "phone": "+254700000001",
        },
    )
    assert registration.status_code == 201
    verified = client.post(
        "/auth/verify-email",
        json={
            "email": email,
            "token": registration.get_json()["verification_token"],
            "tenant_id": tenant_id,
        },
    )
    assert verified.status_code == 200
    login = client.post(
        "/auth/login",
        json={"username": email, "password": TEST_PASSWORD, "tenant_id": tenant_id},
    )
    assert login.status_code == 200
    headers = {"Authorization": f"Bearer {login.get_json()['access_token']}"}

    initial = client.get("/auth/onboarding", headers=headers).get_json()
    assert initial["current_step"] == "welcome"
    assert initial["step_statuses"]["welcome"] == "IN_PROGRESS"
    assert "welcome" not in initial["completed_steps"]

    user_id = login.get_json()["user"]["id"]
    organization_id = f"org_{uuid.uuid4().hex[:12]}"
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(
            id=user_id,
            tenant_id=tenant_id,
        ).one()
        account.attributes = {
            **dict(account.attributes or {}),
            "organization_id": organization_id,
        }
        session.add(Organization(
            id=organization_id,
            tenant_id=tenant_id,
            name="Welcome Test Workspace",
            slug=f"welcome-{uuid.uuid4().hex[:8]}",
            owner_user_id=user_id,
            status="draft",
            settings={
                "onboarding_state": {
                    "current_step": "organization",
                    "step_statuses": {"welcome": "NEEDS_ATTENTION"},
                    "completed_steps": [],
                },
            },
        ))
        session.commit()

    resumed = client.get("/auth/onboarding", headers=headers).get_json()
    assert resumed["current_step"] == "organization"
    assert resumed["step_statuses"]["welcome"] == "COMPLETED"
    assert "welcome" in resumed["completed_steps"]


def test_assisted_case_evidence_is_versioned_and_shared_with_its_administrator(client, monkeypatch):
    monkeypatch.setenv("PESAGUARD_DOCUMENT_STORAGE", "database")
    suffix = uuid.uuid4().hex[:12]
    tenant_id = f"assisted-evidence-{suffix}"
    organization_id = f"org-assisted-evidence-{suffix}"
    case_id = f"case-assisted-evidence-{suffix}"
    customer_id = f"customer-assisted-evidence-{suffix}"
    unassigned_id = f"unassigned-operator-{suffix}"
    now = datetime.now(UTC)
    with SessionLocal() as session:
        session.add(Organization(
            id=organization_id,
            tenant_id=tenant_id,
            name="Assisted Evidence Organization",
            slug=f"assisted-evidence-{suffix}",
            owner_user_id=customer_id,
            onboarding_method="ASSISTED",
            status="draft",
            settings={},
            created_at=now,
            updated_at=now,
        ))
        session.add(UserAccount(
            id=customer_id,
            tenant_id=tenant_id,
            username=f"assisted-admin-{suffix}",
            email=f"assisted-admin-{suffix}@example.com",
            attributes={
                "organization_id": organization_id,
                "assisted_case_id": case_id,
                "onboarding_method": "ASSISTED",
                "email_verified": True,
                "assisted_document_assistance": {
                    "authorized": True,
                    "consent_version": "assisted-document-upload-v1",
                },
            },
        ))
        session.add(AssistedOnboardingCase(
            id=case_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            assigned_to_user_id=f"operations-{suffix}",
            created_by_user_id=f"operations-{suffix}",
            status="document_collection",
            encrypted_details="encrypted-assisted-case",
            created_at=now,
            updated_at=now,
        ))
        session.add(UserAccount(
            id=unassigned_id,
            tenant_id=tenant_id,
            username=f"unassigned-operator-{suffix}",
            roles=["operator"],
            status="active",
        ))
        session.commit()

    monkeypatch.setattr(
        AuthRBAC,
        "check_permission",
        classmethod(lambda _cls, principal, permission: permission in principal.permissions),
    )
    list_case_documents = advanced_features.list_assisted_case_evidence_documents.__wrapped__
    unassigned_operator = User(
        user_id=unassigned_id,
        username=unassigned_id,
        tenant_id=tenant_id,
        roles=["operator"],
        permissions=[],
    )
    with app.test_request_context(f"/auth/onboarding/admin/assisted-cases/{case_id}/documents"):
        g.user = unassigned_operator
        denied_documents, denied_status = list_case_documents(case_id)
    assert denied_status == 404
    cross_tenant_operator = User(
        user_id=unassigned_id,
        username=unassigned_id,
        tenant_id=f"foreign-{suffix}",
        roles=["operator"],
        permissions=[],
    )
    with app.test_request_context(f"/auth/onboarding/admin/assisted-cases/{case_id}/documents"):
        g.user = cross_tenant_operator
        denied_cross_tenant, cross_tenant_status = list_case_documents(case_id)
    assert cross_tenant_status == 404

    first_operator = User(
        user_id=f"operations-first-{suffix}",
        username="first-operator",
        tenant_id=tenant_id,
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
    )
    second_operator = User(
        user_id=f"operations-second-{suffix}",
        username="second-operator",
        tenant_id=tenant_id,
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
    )
    operations_headers = {"Authorization": "Bearer assisted-evidence-operations"}
    first_content = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF"
    second_content = b"%PDF-1.4\n2 0 obj\n<<>>\nendobj\n%%EOF"
    with monkeypatch.context() as operations_auth:
        operations_auth.setattr(
            AuthRBAC,
            "verify_token",
            classmethod(lambda _cls, _token: first_operator),
        )
        operations_auth.setattr(
            AuthRBAC,
            "check_permission",
            classmethod(lambda _cls, user, permission: permission in user.permissions),
        )
        first_upload = client.post(
            f"/auth/onboarding/admin/assisted-cases/{case_id}/documents",
            headers=operations_headers,
            data={
                "document_type": "certificate_of_incorporation",
                "file": (BytesIO(first_content), "certificate.pdf", "application/pdf"),
            },
        )
        assert first_upload.status_code == 201, first_upload.get_data(as_text=True)
        first_document_id = first_upload.get_json()["document"]["id"]

        operations_auth.setattr(
            AuthRBAC,
            "verify_token",
            classmethod(lambda _cls, _token: second_operator),
        )
        second_upload = client.post(
            f"/auth/onboarding/admin/assisted-cases/{case_id}/documents",
            headers=operations_headers,
            data={
                "document_type": "certificate_of_incorporation",
                "file": (BytesIO(second_content), "certificate-current.pdf", "application/pdf"),
            },
        )
        assert second_upload.status_code == 201, second_upload.get_data(as_text=True)
        second_document = second_upload.get_json()["document"]
        assert second_document["version"] == 2
        assert second_document["assisted_case_id"] == case_id

        case_documents = client.get(
            f"/auth/onboarding/admin/assisted-cases/{case_id}/documents",
            headers=operations_headers,
        )
        assert case_documents.status_code == 200
        assert [item["id"] for item in case_documents.get_json()["items"]] == [second_document["id"]]

    customer = User(
        user_id=customer_id,
        username=f"assisted-admin-{suffix}",
        tenant_id=tenant_id,
        roles=[],
        permissions=[],
    )
    with monkeypatch.context() as customer_auth:
        customer_auth.setattr(
            AuthRBAC,
            "verify_token",
            classmethod(lambda _cls, _token: customer),
        )
        evidence_headers = {"Authorization": "Bearer assisted-evidence-customer"}
        evidence = client.get(
            "/auth/onboarding/verification-documents",
            headers=evidence_headers,
        )
        assert evidence.status_code == 200
        assert [item["id"] for item in evidence.get_json()["documents"]] == [second_document["id"]]
        private_document = client.get(
            f"/auth/onboarding/verification-documents/{second_document['id']}/download",
            headers=evidence_headers,
        )
        assert private_document.status_code == 200
        assert private_document.data == second_content
        assert private_document.headers["Cache-Control"] == "private, no-store"
        assert client.get(
            f"/auth/onboarding/verification-documents/{first_document_id}/download",
            headers=evidence_headers,
        ).data == first_content

        unrelated_customer = User(
            user_id=f"unrelated-customer-{suffix}",
            username="unrelated-customer",
            tenant_id=tenant_id,
            roles=[],
            permissions=[],
        )
        customer_auth.setattr(
            AuthRBAC,
            "verify_token",
            classmethod(lambda _cls, _token: unrelated_customer),
        )
        assert client.get(
            "/auth/onboarding/verification-documents",
            headers=evidence_headers,
        ).status_code == 409

    with monkeypatch.context() as foreign_operations_auth:
        foreign_operator = User(
            user_id=f"foreign-operations-{suffix}",
            username="foreign-operator",
            tenant_id=f"foreign-{tenant_id}",
            roles=["platform-admin"],
            permissions=["manage:all_tenants"],
        )
        foreign_operations_auth.setattr(
            AuthRBAC,
            "verify_token",
            classmethod(lambda _cls, _token: foreign_operator),
        )
        foreign_operations_auth.setattr(
            AuthRBAC,
            "check_permission",
            classmethod(lambda _cls, user, permission: permission in user.permissions),
        )
        assert client.get(
            f"/auth/onboarding/admin/assisted-cases/{case_id}/documents",
            headers=operations_headers,
        ).status_code == 404

    with SessionLocal() as session:
        document_ids = [
            row[0]
            for row in session.query(OnboardingEvidenceDocument.id).filter_by(
                tenant_id=tenant_id,
                assisted_case_id=case_id,
            ).all()
        ]
        if document_ids:
            assert session.query(ActionAuditEntry).filter(
                ActionAuditEntry.tenant_id == tenant_id,
                ActionAuditEntry.resource_id.in_(document_ids),
                ActionAuditEntry.action == "assisted_onboarding.document_uploaded",
            ).count() == len(document_ids)
            session.query(OnboardingTimelineEvent).filter(
                OnboardingTimelineEvent.tenant_id == tenant_id,
                OnboardingTimelineEvent.organization_id == organization_id,
            ).delete(synchronize_session=False)
            session.query(OnboardingInAppNotification).filter_by(
                tenant_id=tenant_id,
                organization_id=organization_id,
            ).delete(synchronize_session=False)
            session.query(OnboardingEvidenceDocument).filter(
                OnboardingEvidenceDocument.id.in_(document_ids),
            ).delete(synchronize_session=False)
        session.query(AssistedOnboardingCase).filter_by(
            id=case_id,
            tenant_id=tenant_id,
        ).delete(synchronize_session=False)
        session.query(UserAccount).filter_by(
            id=customer_id,
            tenant_id=tenant_id,
        ).delete(synchronize_session=False)
        session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).delete(synchronize_session=False)
        session.commit()


def test_onboarding_progress_resumes_and_completion_is_idempotent(client, monkeypatch):
    email_payloads = []
    import r2_storage

    class FakeOnboardingR2Store:
        def __init__(self):
            self.objects = {}

        def put(self, object_key, content, content_type):
            self.objects[object_key] = content

        def get(self, object_key):
            return self.objects[object_key]

        def delete(self, object_key):
            self.objects.pop(object_key, None)

    r2_store = FakeOnboardingR2Store()
    monkeypatch.setenv("PESAGUARD_DOCUMENT_STORAGE", "r2")
    monkeypatch.setenv("CLOUDFLARE_R2_ACCOUNT_ID", "a" * 32)
    monkeypatch.setenv("CLOUDFLARE_R2_ACCESS_KEY_ID", "test-access")
    monkeypatch.setenv("CLOUDFLARE_R2_SECRET_ACCESS_KEY", "test-secret")
    monkeypatch.setenv("CLOUDFLARE_R2_BUCKET", "pesaguard-test")
    monkeypatch.setenv("PESAGUARD_APP_URL", "https://app.pesaguard.co.ke")
    monkeypatch.setattr(r2_storage, "R2ObjectStore", lambda: r2_store)
    monkeypatch.setattr(
        advanced_features,
        "dispatch_email_template",
        lambda payload: email_payloads.append(dict(payload))
        or SimpleNamespace(ok=True, message_id="email-message", error_code=None),
    )
    email = f"onboarding-{uuid.uuid4().hex}@example.com"
    tenant_id = f"onboarding-{uuid.uuid4().hex[:8]}"
    username = f"onboarding-{uuid.uuid4().hex[:12]}"
    registration = client.post(
        "/auth/register",
        json={
            "username": username,
            "email": email,
            "password": TEST_PASSWORD,
            "tenant_id": tenant_id,
            "first_name": "Onboarding",
            "last_name": "Tester",
            "display_name": "Onboarding Tester",
            "phone": "+254700000001",
        },
    )
    assert registration.status_code == 201, registration.get_data(as_text=True)
    verified = client.post(
        "/auth/verify-email",
        json={
            "email": email,
            "token": registration.get_json()["verification_token"],
            "tenant_id": tenant_id,
        },
    )
    assert verified.status_code == 200
    login = client.post(
        "/auth/login",
        json={"username": email, "password": TEST_PASSWORD, "tenant_id": tenant_id},
    )
    assert login.status_code == 200
    headers = {"Authorization": f"Bearer {login.get_json()['access_token']}"}

    kra_verification = client.post(
        "/auth/onboarding/kra-pin/verify",
        headers=headers,
        json={"tax_identifier": "A123456789B"},
    )
    assert kra_verification.status_code == 503
    assert kra_verification.get_json()["error"]["code"] == "kra_verification_unavailable"
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(
            id=login.get_json()["user"]["id"],
            tenant_id=tenant_id,
        ).one()
        assert "kra_pin_verification" not in dict(account.attributes or {})

    initial = client.get("/auth/onboarding", headers=headers)
    assert initial.status_code == 200
    assert initial.headers["Cache-Control"] == "no-store"
    initial_state = initial.get_json()
    assert initial_state["current_step"] == "welcome"
    assert initial_state["step_statuses"]["welcome"] == "IN_PROGRESS"
    assert initial_state["step_statuses"]["organization"] == "NOT_STARTED"
    assert initial_state["organization_id"] is None
    assert "welcome" not in initial_state["completed_steps"]

    saved_data = {
        "organization_name": "Retained Name",
        "organization_type": "SACCO",
        "registration_number": "BR-10422",
        "tax_identifier": "A123456789B",
        "business_email": email,
        "contact_phone": "+254700000001",
        "region": "Nairobi",
        "city": "Nairobi",
        "business_website": "https://example.co.ke",
        "workspace_name": "Retained Workspace",
        "workspace_slug": f"retained-workspace-{uuid.uuid4().hex[:8]}",
        "terms_accepted": True,
    }
    saved = client.post(
        "/auth/onboarding/progress",
        headers=headers,
        json={"current_step": "organization", "data": saved_data, "save_for_later": True},
    )
    assert saved.status_code == 200, saved.get_data(as_text=True)
    organization_id = saved.get_json()["organization_id"]
    assert organization_id
    saved_status = client.get("/auth/onboarding", headers=headers).get_json()
    assert saved_status["organization_id"] == organization_id
    assert saved_status["data"]["workspace_name"] == "Retained Workspace"
    assert saved_status["data"]["workspace_slug"] == saved_data["workspace_slug"]
    assert saved_status["step_statuses"]["organization"] == "COMPLETED"
    assert [payload["template"] for payload in email_payloads] == ["onboarding_saved_reminder"]

    invalid_document = client.post(
        "/auth/onboarding/verification-documents",
        headers=headers,
        data={
            "document_type": "certificate_of_incorporation",
            "file": (BytesIO(b"not a PDF"), "certificate.pdf", "application/pdf"),
        },
    )
    assert invalid_document.status_code == 400
    assert invalid_document.get_json()["error"]["details"]["field"] == "file"
    uploaded_document = client.post(
        "/auth/onboarding/verification-documents",
        headers=headers,
        data={
            "document_type": "certificate_of_incorporation",
            "file": (
                BytesIO(b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF"),
                "certificate.pdf",
                "application/pdf",
            ),
        },
    )
    assert uploaded_document.status_code == 201, uploaded_document.get_data(as_text=True)
    assert len(r2_store.objects) == 1
    first_document = uploaded_document.get_json()["document"]
    replacement_content = b"%PDF-1.4\n2 0 obj\n<<>>\nendobj\n%%EOF"
    replacement = client.post(
        "/auth/onboarding/verification-documents",
        headers=headers,
        data={
            "document_type": "certificate_of_incorporation",
            "file": (
                BytesIO(replacement_content),
                "certificate-replacement.pdf",
                "application/pdf",
            ),
        },
    )
    assert replacement.status_code == 201
    assert replacement.get_json()["document"]["version"] == 2
    assert replacement.get_json()["document"]["verification_status"] == "UPLOADED"
    assert len(r2_store.objects) == 2
    evidence = client.get("/auth/onboarding/verification-documents", headers=headers).get_json()["documents"]
    assert len(evidence) == 1
    assert evidence[0]["storage_status"] == "stored"
    assert evidence[0]["id"] == replacement.get_json()["document"]["id"]
    previous_version = client.get(
        f"/auth/onboarding/verification-documents/{first_document['id']}/download",
        headers=headers,
    )
    assert previous_version.status_code == 200
    assert previous_version.data == b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF"

    operations_admin = User(
        user_id=f"evidence-reviewer-{uuid.uuid4().hex[:8]}",
        username="evidence-reviewer",
        tenant_id="platform-system",
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
    )
    operations_headers = {"Authorization": "Bearer evidence-review-token"}
    with monkeypatch.context() as operations_auth:
        operations_auth.setattr(
            AuthRBAC,
            "verify_token",
            classmethod(lambda _cls, _token: operations_admin),
        )
        operations_auth.setattr(
            AuthRBAC,
            "check_permission",
            classmethod(lambda _cls, principal, permission: permission in principal.permissions),
        )
        queue = client.get(
            "/auth/onboarding/admin/document-reviews",
            headers=operations_headers,
        )
        assert queue.status_code == 200
        queued_document = next(
            item for item in queue.get_json()["items"]
            if item["id"] == replacement.get_json()["document"]["id"]
        )
        assert queued_document["organization_id"] == organization_id
        private_file = client.get(
            f"/auth/onboarding/admin/organizations/{organization_id}/documents/{queued_document['id']}/download",
            headers=operations_headers,
        )
        assert private_file.status_code == 200
        assert private_file.data == replacement_content
        assert private_file.headers["Cache-Control"] == "private, no-store"
        wrong_organization_file = client.get(
            f"/auth/onboarding/admin/organizations/{organization_id}-other/documents/{queued_document['id']}/download",
            headers=operations_headers,
        )
        assert wrong_organization_file.status_code == 404

        with SessionLocal() as session:
            reviewed_document = session.query(OnboardingEvidenceDocument).filter_by(
                id=queued_document["id"],
            ).one()
            original_digest = reviewed_document.content_sha256
            reviewed_document.content_sha256 = "0" * 64
            session.commit()
        try:
            integrity_failure = client.get(
                f"/auth/onboarding/admin/organizations/{organization_id}/documents/{queued_document['id']}/download",
                headers=operations_headers,
            )
            assert integrity_failure.status_code == 409
            assert integrity_failure.get_json()["error"]["code"] == "document_integrity_failed"
        finally:
            with SessionLocal() as session:
                reviewed_document = session.query(OnboardingEvidenceDocument).filter_by(
                    id=queued_document["id"],
                ).one()
                reviewed_document.content_sha256 = original_digest
                session.commit()

        reupload_key = f"document-review-{uuid.uuid4().hex[:12]}"
        invalid_review = client.post(
            f"/auth/onboarding/admin/documents/{queued_document['id']}/review",
            headers={**operations_headers, "Idempotency-Key": f"invalid-review-{uuid.uuid4().hex[:8]}"},
            json={"decision": "request_reupload", "reason": "  "},
        )
        assert invalid_review.status_code == 400
        reupload = client.post(
            f"/auth/onboarding/admin/documents/{queued_document['id']}/review",
            headers={**operations_headers, "Idempotency-Key": reupload_key},
            json={"decision": "request_reupload", "reason": "Upload a current signed certificate."},
        )
        assert reupload.status_code == 200
        assert reupload.get_json()["status"] == "REUPLOAD_REQUIRED"
        assert client.post(
            f"/auth/onboarding/admin/documents/{queued_document['id']}/review",
            headers={**operations_headers, "Idempotency-Key": reupload_key},
            json={"decision": "request_reupload", "reason": "Upload a current signed certificate."},
        ).status_code == 200

    assert client.get("/auth/onboarding/admin/document-reviews").status_code in {401, 403}
    customer_evidence = client.get(
        "/auth/onboarding/verification-documents",
        headers=headers,
    ).get_json()["documents"]
    assert customer_evidence[0]["verification_status"] == "REUPLOAD_REQUIRED"
    third_upload = client.post(
        "/auth/onboarding/verification-documents",
        headers=headers,
        data={
            "document_type": "certificate_of_incorporation",
            "file": (
                BytesIO(replacement_content),
                "certificate-final.pdf",
                "application/pdf",
            ),
        },
    )
    assert third_upload.status_code == 201
    assert third_upload.get_json()["document"]["version"] == 3
    with monkeypatch.context() as operations_auth:
        operations_auth.setattr(
            AuthRBAC,
            "verify_token",
            classmethod(lambda _cls, _token: operations_admin),
        )
        operations_auth.setattr(
            AuthRBAC,
            "check_permission",
            classmethod(lambda _cls, principal, permission: permission in principal.permissions),
        )
        verify_key = f"document-verify-{uuid.uuid4().hex[:12]}"
        verified = client.post(
            f"/auth/onboarding/admin/documents/{third_upload.get_json()['document']['id']}/review",
            headers={
                **operations_headers,
                "Idempotency-Key": verify_key,
            },
            json={"decision": "verify", "reason": ""},
        )
        assert verified.status_code == 200
        assert verified.get_json()["status"] == "VERIFIED"
        verified_again = client.post(
            f"/auth/onboarding/admin/documents/{third_upload.get_json()['document']['id']}/review",
            headers={**operations_headers, "Idempotency-Key": verify_key},
            json={"decision": "verify", "reason": ""},
        )
        assert verified_again.status_code == 200
        review_digest = hashlib.sha256(verify_key.encode()).hexdigest()
        with SessionLocal() as session:
            assert session.query(OnboardingTimelineEvent).filter_by(
                tenant_id=tenant_id,
                idempotency_key=f"evidence-review:{third_upload.get_json()['document']['id']}:{review_digest}",
            ).count() == 1
            assert session.query(OnboardingInAppNotification).filter_by(
                tenant_id=tenant_id,
                idempotency_key=f"evidence-review-notification:{third_upload.get_json()['document']['id']}:{review_digest}",
            ).count() == 1
            assert session.query(ActionAuditEntry).filter_by(
                tenant_id=tenant_id,
                idempotency_key=f"onboarding.document-review:{third_upload.get_json()['document']['id']}:{review_digest}",
            ).count() == 1
        remaining_reviews = client.get(
            "/auth/onboarding/admin/document-reviews",
            headers=operations_headers,
        ).get_json()["items"]
        assert all(
            item["id"] != third_upload.get_json()["document"]["id"]
            for item in remaining_reviews
        )

    invalid = client.post(
        "/auth/onboarding/progress",
        headers=headers,
        json={
            "current_step": "organization",
            "data": {"organization_name": "Retained Name", "business_website": "javascript:alert(1)"},
        },
    )
    assert invalid.status_code == 400
    assert invalid.get_json()["error"]["details"]["field"] == "business_website"
    unchanged = client.get("/auth/onboarding", headers=headers).get_json()
    assert unchanged["data"]["organization_name"] == "Retained Name"

    repeated_save_for_later = client.post(
        "/auth/onboarding/progress",
        headers=headers,
        json={"current_step": "organization", "data": saved_data, "save_for_later": True},
    )
    assert repeated_save_for_later.status_code == 200
    assert [payload["template"] for payload in email_payloads] == ["onboarding_saved_reminder"]
    review_saved = client.post(
        "/auth/onboarding/progress",
        headers=headers,
        json={"current_step": "review", "data": {"terms_accepted": True}},
    )
    assert review_saved.status_code == 200
    resumed = client.get("/auth/onboarding", headers=headers).get_json()
    assert resumed["current_step"] == "review"
    assert resumed["data"]["organization_name"] == "Retained Name"
    assert resumed["data"]["workspace_name"] == "Retained Workspace"
    assert resumed["data"]["workspace_slug"] == saved_data["workspace_slug"]
    assert resumed["organization_id"] == organization_id
    assert resumed["step_statuses"]["organization"] == "COMPLETED"
    assert resumed["data"]["registration_number"] == "BR-10422"

    user_id = login.get_json()["user"]["id"]
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).one()
        attributes = dict(account.attributes or {})
        attributes["organization_verification"] = {"status": "review_required"}
        account.attributes = attributes
        session.commit()

    completion_headers = {**headers, "Idempotency-Key": str(uuid.uuid4())}
    wrong_workspace = client.post(
        "/auth/onboarding/complete",
        headers=completion_headers,
        json={"organization_id": "org-from-another-workspace"},
    )
    assert wrong_workspace.status_code == 404
    activation_payload = {"organization_id": organization_id}
    first = client.post(
        "/auth/onboarding/complete",
        headers=completion_headers,
        json=activation_payload,
    )
    second = client.post(
        "/auth/onboarding/complete",
        headers=completion_headers,
        json=activation_payload,
    )
    assert first.status_code == second.status_code == 409
    assert first.get_json()["error"]["code"] == second.get_json()["error"]["code"] == "application_submission_required"
    assert [payload["template"] for payload in email_payloads] == ["onboarding_saved_reminder"]

    # The legacy completion route must not create the submission or change a
    # draft. Seed persisted submission facts for the following readback checks.
    with SessionLocal() as session:
        applicant = session.get(UserAccount, user_id)
        organization = session.get(Organization, organization_id)
        assert applicant.attributes["onboarding_completed"] is False
        assert organization.status == "draft"
        assert session.query(OnboardingSubmission).filter_by(
            tenant_id=tenant_id, organization_id=organization_id,
        ).first() is None
        seed_application(session, tenant_id, organization_id, user_id, verification="SUBMITTED")
        applicant.attributes = {
            **applicant.attributes, "onboarding_completed": True, "onboarding_current_step": "complete",
            "onboarding_activation": {"status": "PENDING_VERIFICATION"},
        }
        organization.status = "pending_verification"
        session.commit()
    readback_headers = {**headers, "Idempotency-Key": str(uuid.uuid4())}
    for _ in range(2):
        readback = client.post("/auth/onboarding/complete", headers=readback_headers, json=activation_payload)
        assert readback.status_code == 200, readback.get_json()
        assert readback.get_json()["organization_id"] == organization_id
        assert readback.get_json()["activation_status"] == "PENDING_VERIFICATION"
    with SessionLocal() as session:
        organizations = session.query(Organization).filter_by(
            tenant_id=tenant_id, owner_user_id=user_id,
        ).all()
        memberships = session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id, user_id=user_id,
        ).all()
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).one()
        assert len(organizations) == 1
        assert len(memberships) == 1
        assert organizations[0].status == "pending_verification"
        assert memberships[0].role == "owner"
        assert memberships[0].active is True
        assert account.attributes["onboarding_completed"] is True
        assert account.attributes["onboarding_current_step"] == "complete"
        assert account.attributes["onboarding_activation"]["status"] == "PENDING_VERIFICATION"
        assert account.attributes["organization_verification"]["status"] == "review_required"
    final = client.get("/auth/onboarding", headers=headers).get_json()
    assert final["onboarding_required"] is False
    assert final["current_step"] == "complete"
    assert final["activation_status"] == "PENDING_VERIFICATION"

    completed_login = client.post(
        "/auth/login",
        json={"username": email, "password": TEST_PASSWORD, "tenant_id": tenant_id},
    )
    assert completed_login.status_code == 200
    completed_headers = {
        "Authorization": f"Bearer {completed_login.get_json()['access_token']}",
    }
    after_login = client.get("/auth/onboarding", headers=completed_headers).get_json()
    assert after_login["onboarding_required"] is False
    assert after_login["current_step"] == "complete"
    assert after_login["activation_status"] == "PENDING_VERIFICATION"

    refreshed_principal = AuthRBAC.verify_token(login.get_json()["access_token"])
    assert refreshed_principal is not None
    assert refreshed_principal.onboarding_completed is True
    assert refreshed_principal.organization_id == organization_id

    @require_auth()
    def protected_dashboard_action():
        return {"ok": True}, 200

    with app.test_request_context(
        "/api/v1/dashboard/overview",
        method="GET",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = refreshed_principal
        read_response, read_status = protected_dashboard_action()
    assert read_status == 403
    assert read_response.get_json()["code"] == "ACCOUNT_PENDING_APPROVAL"

    with app.test_request_context(
        "/api/v1/integrations/mpesa/connect",
        method="POST",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = refreshed_principal
        blocked_financial_write, blocked_status = protected_dashboard_action()
    assert blocked_status == 403
    assert blocked_financial_write.get_json()["code"] == "ACCOUNT_PENDING_APPROVAL"

    foreign_email = f"foreign-{uuid.uuid4().hex}@example.com"
    foreign_tenant = f"foreign-{uuid.uuid4().hex[:8]}"
    foreign_username = f"foreign-{uuid.uuid4().hex[:12]}"
    foreign_registration = client.post(
        "/auth/register",
        json={
            "username": foreign_username,
            "email": foreign_email,
            "password": TEST_PASSWORD,
            "tenant_id": foreign_tenant,
            "first_name": "Foreign",
            "last_name": "Owner",
            "display_name": "Foreign Owner",
            "phone": "+254700000003",
        },
    )
    assert foreign_registration.status_code == 201
    foreign_verified = client.post(
        "/auth/verify-email",
        json={
            "email": foreign_email,
            "token": foreign_registration.get_json()["verification_token"],
            "tenant_id": foreign_tenant,
        },
    )
    assert foreign_verified.status_code == 200
    foreign_login = client.post(
        "/auth/login",
        json={"username": foreign_email, "password": TEST_PASSWORD, "tenant_id": foreign_tenant},
    )
    assert foreign_login.status_code == 200
    foreign_user_id = foreign_login.get_json()["user"]["id"]
    with SessionLocal() as session:
        foreign_account = session.query(UserAccount).filter_by(
            id=foreign_user_id,
            tenant_id=foreign_tenant,
        ).one()
        foreign_attributes = dict(foreign_account.attributes or {})
        foreign_attributes["organization_id"] = organization_id
        foreign_account.attributes = foreign_attributes
        session.commit()
    foreign_activation = client.post(
        "/auth/onboarding/complete",
        headers={
            "Authorization": f"Bearer {foreign_login.get_json()['access_token']}",
            "Idempotency-Key": str(uuid.uuid4()),
        },
        json=activation_payload,
    )
    assert foreign_activation.status_code == 404
    target_user_id = f"member-{uuid.uuid4().hex[:12]}"
    target_email = f"{target_user_id}@example.com"
    with SessionLocal() as session:
        organization = session.query(Organization).filter_by(
            tenant_id=tenant_id,
            owner_user_id=user_id,
        ).one()
        session.add_all([
            UserAccount(
                id=target_user_id,
                tenant_id=tenant_id,
                username="Workspace member",
                email=target_email,
                attributes={"email_verified": True},
            ),
            OrganizationMembership(
                id=f"membership-{uuid.uuid4().hex[:12]}",
                tenant_id=tenant_id,
                user_id=target_user_id,
                organization_id=organization.id,
                role="finance",
                active=True,
            ),
        ])
        session.commit()
        member_id = session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id,
            user_id=target_user_id,
        ).one().id
    denied_while_pending = client.patch(
        f"/auth/onboarding/team/members/{member_id}", headers=headers, json={"role": "read-only"},
    )
    assert denied_while_pending.status_code == 403
    with SessionLocal() as session:
        organization = session.get(Organization, organization_id)
        account = session.get(UserAccount, user_id)
        submission = session.query(OnboardingSubmission).filter_by(
            tenant_id=tenant_id, organization_id=organization_id,
        ).one()
        organization.status = "active"
        account.attributes = {**account.attributes, "organization_verification": {"status": "verified"}}
        submission.application_status = "ACTIVE"
        submission.provisioning_status = "ACTIVE"
        submission.organization_verification_status = "VERIFIED"
        record_approval(session, submission)
        session.commit()
    role_change = client.patch(
        f"/auth/onboarding/team/members/{member_id}",
        headers=headers,
        json={"role": "read-only"},
    )
    assert role_change.status_code == 200
    assert email_payloads[-1]["template"] == "access_updated"
    assert email_payloads[-1]["change"] == "role_changed"
    assert email_payloads[-1]["to"] == target_email
    access_revoked = client.delete(
        f"/auth/onboarding/team/members/{member_id}",
        headers=headers,
    )
    assert access_revoked.status_code == 200
    assert email_payloads[-1]["template"] == "access_updated"
    assert email_payloads[-1]["change"] == "access_revoked"
    with SessionLocal() as session:
        membership = session.query(OrganizationMembership).filter_by(
            id=member_id,
            tenant_id=tenant_id,
        ).one()
        assert membership.active is False
    with SessionLocal() as session:
        session.query(OnboardingEvidenceDocument).filter_by(user_id=user_id, tenant_id=tenant_id).delete()
        session.query(OrganizationMembership).filter_by(user_id=target_user_id, tenant_id=tenant_id).delete()
        session.query(UserAccount).filter_by(id=target_user_id, tenant_id=tenant_id).delete()
        session.query(OrganizationMembership).filter_by(user_id=user_id, tenant_id=tenant_id).delete()
        session.query(OnboardingApplicationDecision).filter_by(organization_id=organization_id, tenant_id=tenant_id).delete()
        session.query(OnboardingSubmission).filter_by(organization_id=organization_id, tenant_id=tenant_id).delete()
        session.query(OrganizationApproval).filter_by(organization_id=organization_id, tenant_id=tenant_id).delete()
        session.query(Organization).filter_by(owner_user_id=user_id, tenant_id=tenant_id).delete()
        session.query(UserSession).filter_by(user_id=user_id, tenant_id=tenant_id).delete()
        session.query(UserIdentity).filter_by(email=email, tenant_id=tenant_id).delete()
        session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).delete()
        session.query(UserSession).filter_by(user_id=foreign_user_id, tenant_id=foreign_tenant).delete()
        session.query(UserIdentity).filter_by(email=foreign_email, tenant_id=foreign_tenant).delete()
        session.query(UserAccount).filter_by(email=foreign_email, tenant_id=foreign_tenant).delete()
        session.commit()


def test_verification_review_submission_and_decision_are_idempotent(client, monkeypatch):
    from pesaguard_backend_pipeline.communications.models import CommunicationNotification, CommunicationOutboxEntry

    email = f"verification-review-{uuid.uuid4().hex}@example.com"
    tenant_id = f"review-{uuid.uuid4().hex[:8]}"
    username = f"review-{uuid.uuid4().hex[:12]}"
    registration = client.post(
        "/auth/register",
        json={
            "username": username,
            "email": email,
            "password": TEST_PASSWORD,
            "tenant_id": tenant_id,
            "first_name": "Review",
            "last_name": "Tester",
            "display_name": "Review Tester",
            "phone": "+254700000002",
        },
    )
    assert registration.status_code == 201, registration.get_data(as_text=True)
    verified = client.post(
        "/auth/verify-email",
        json={
            "email": email,
            "token": registration.get_json()["verification_token"],
            "tenant_id": tenant_id,
        },
    )
    assert verified.status_code == 200
    login = client.post(
        "/auth/login",
        json={"username": email, "password": TEST_PASSWORD, "tenant_id": tenant_id},
    )
    assert login.status_code == 200
    user_id = login.get_json()["user"]["id"]
    auth_headers = {"Authorization": f"Bearer {login.get_json()['access_token']}"}

    progress = client.post(
        "/auth/onboarding/progress",
        headers=auth_headers,
        json={
            "current_step": "verification",
            "data": {
                "organization_name": "Review Test Organization",
                "registration_number": "BR-10422",
                "submitter_is_director": True,
            },
        },
    )
    assert progress.status_code == 200

    with monkeypatch.context() as policy:
        policy.setenv(
            "PESAGUARD_ONBOARDING_DOCUMENT_REQUIREMENTS",
            '{"DEFAULT":["memorandum_articles","bank_settlement_proof"]}',
        )
        listing = client.get("/auth/onboarding/verification-documents", headers=auth_headers)
        assert listing.status_code == 200, listing.get_json()
        expected = ["bank_settlement_proof", "memorandum_articles"]
        assert listing.get_json()["base_required_document_types"] == expected
        assert listing.get_json()["required_document_types"] == expected
        missing_configured = client.post("/auth/onboarding/verification/submit", headers=auth_headers)
        assert missing_configured.status_code == 400
        assert missing_configured.get_json()["error"]["details"]["missing_document_types"] == expected

    missing_submission = client.post(
        "/auth/onboarding/verification/submit",
        headers=auth_headers,
    )
    assert missing_submission.status_code == 400
    assert set(missing_submission.get_json()["error"]["details"]["missing_document_types"]) == {
        "certificate_of_incorporation",
        "kra_pin_certificate",
        "beneficial_ownership_disclosure",
        "authorized_signatory_id",
    }
    progress = client.post(
        "/auth/onboarding/progress",
        headers=auth_headers,
        json={
            "current_step": "verification",
            "data": {"submitter_is_director": False},
        },
    )
    assert progress.status_code == 200
    missing_authorization = client.post(
        "/auth/onboarding/verification/submit",
        headers=auth_headers,
    )
    assert missing_authorization.status_code == 400
    assert set(missing_authorization.get_json()["error"]["details"]["missing_document_types"]) == {
        "certificate_of_incorporation",
        "kra_pin_certificate",
        "beneficial_ownership_disclosure",
        "authorized_signatory_id",
        "authorization_letter",
    }

    evidence_content = b"%PDF-1.4\n%%EOF"
    for document_type in (
        "certificate_of_incorporation",
        "kra_pin_certificate",
        "beneficial_ownership_disclosure",
        "authorized_signatory_id",
    ):
        upload_response = client.post(
            "/auth/onboarding/verification-documents",
            headers=auth_headers,
            data={
                "document_type": document_type,
                "file": (
                    BytesIO(evidence_content),
                    f"{document_type}.pdf",
                    "application/pdf",
                ),
            },
        )
        assert upload_response.status_code == 201, upload_response.get_data(as_text=True)

    still_missing_authorization = client.post(
        "/auth/onboarding/verification/submit",
        headers=auth_headers,
    )
    assert still_missing_authorization.status_code == 400
    assert still_missing_authorization.get_json()["error"]["details"]["missing_document_types"] == [
        "authorization_letter",
    ]
    authorization_upload = client.post(
        "/auth/onboarding/verification-documents",
        headers=auth_headers,
        data={
            "document_type": "authorization_letter",
            "file": (BytesIO(evidence_content), "authorization_letter.pdf", "application/pdf"),
        },
    )
    assert authorization_upload.status_code == 201, authorization_upload.get_data(as_text=True)

    first_submission = client.post("/auth/onboarding/verification/submit", headers=auth_headers)
    assert first_submission.status_code == 200
    for document_type in ("mpesa_account_proof", "bank_settlement_proof"):
        optional_upload = client.post(
            "/auth/onboarding/verification-documents",
            headers=auth_headers,
            data={
                "document_type": document_type,
                "file": (
                    BytesIO(evidence_content),
                    f"{document_type}.pdf",
                    "application/pdf",
                ),
            },
        )
        assert optional_upload.status_code == 201, optional_upload.get_data(as_text=True)
    retry_submission = client.post("/auth/onboarding/verification/submit", headers=auth_headers)
    assert retry_submission.status_code == 200
    job_id = first_submission.get_json()["job_id"]
    assert first_submission.get_json()["status"] == "review_required"
    assert retry_submission.get_json()["job_id"] == job_id

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).one()
        attributes = dict(account.attributes or {})
        attributes["onboarding_completed"] = True
        account.attributes = attributes
        session.commit()
    reviewer_login = client.post(
        "/auth/login",
        json={"username": email, "password": TEST_PASSWORD, "tenant_id": tenant_id},
    )
    assert reviewer_login.status_code == 200
    assert reviewer_login.get_json()["user"]["tenant_id"] == tenant_id
    reviewer_headers = {
        "Authorization": f"Bearer {reviewer_login.get_json()['access_token']}",
    }
    monkeypatch.setattr(
        advanced_features.AuthRBAC,
        "check_permission",
        staticmethod(lambda *_args: True),
    )

    queue = client.get("/auth/review/onboarding-verification", headers=reviewer_headers)
    assert queue.status_code == 200
    assert [item["job_id"] for item in queue.get_json()["items"]] == [job_id]
    detail = client.get(
        f"/auth/review/onboarding-verification/{job_id}",
        headers=reviewer_headers,
    )
    assert detail.status_code == 200
    assert detail.get_json()["integrity_status"] == "passed"
    assert len(detail.get_json()["documents"]) == 7

    decision_headers = {
        **reviewer_headers,
        "Idempotency-Key": "review-decision-1",
    }
    decision_body = {"decision": "approve", "reason": "Evidence matches the submitted profile."}
    decision = client.post(
        f"/auth/review/onboarding-verification/{job_id}",
        headers=decision_headers,
        json=decision_body,
    )
    assert decision.status_code == 200, decision.get_data(as_text=True)
    assert decision.get_json()["status"] == "verified", decision.get_data(as_text=True)
    with SessionLocal() as session:
        notification = session.query(CommunicationNotification).filter_by(
            tenant_id=tenant_id, template_id="onboarding.organization_verification",
        ).one()
        assert notification.recipient == email
        assert notification.status == "queued"
        assert "Evidence matches the submitted profile." not in notification.message
        assert "/dashboard" not in notification.metadata_json["html"]
        assert session.query(CommunicationOutboxEntry).filter_by(notification_id=notification.id).count() == 1
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).one()
        organization = session.query(Organization).filter_by(
            tenant_id=tenant_id,
            owner_user_id=user_id,
        ).one()
        assert account.attributes["organization_verification"]["status"] == "verified", (
            account.attributes["organization_verification"]
        )
        assert account.attributes["organization_verification"]["review_decision"]["idempotency_key"] == "review-decision-1"
        assert organization.status == "pending_approval"
        assert organization.settings["activation"]["status"] == "PENDING_APPROVAL"
        assert account.attributes["onboarding_activation"]["status"] == "PENDING_APPROVAL"
    retry = client.post(
        f"/auth/review/onboarding-verification/{job_id}",
        headers=decision_headers,
        json=decision_body,
    )
    reused_key = client.post(
        f"/auth/review/onboarding-verification/{job_id}",
        headers=decision_headers,
        json={"decision": "reject", "reason": "Different decision."},
    )
    assert decision.status_code == 200
    assert retry.status_code == 200
    assert retry.get_json()["review_id"] == decision.get_json()["review_id"]
    assert reused_key.status_code == 409
    with SessionLocal() as session:
        assert session.query(CommunicationNotification).filter_by(
            tenant_id=tenant_id, template_id="onboarding.organization_verification",
        ).count() == 1
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).one()
        assert account.attributes["organization_verification"]["status"] == "verified"
        session.query(OnboardingEvidenceDocument).filter_by(
            user_id=user_id, tenant_id=tenant_id,
        ).delete()
        session.query(UserSession).filter_by(user_id=user_id, tenant_id=tenant_id).delete()
        session.query(UserIdentity).filter_by(email=email, tenant_id=tenant_id).delete()
        session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).delete()
        session.commit()


def test_staging_registration_never_exposes_verification_token(client, monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "staging")
    monkeypatch.setenv("PESAGUARD_ENV", "staging")
    email = f"staging-user-{uuid.uuid4().hex}@example.com"
    tenant_id = f"staging-{uuid.uuid4().hex[:8]}"
    _clean_user_email(email, tenant_id)
    response = client.post(
        "/auth/register",
        json={
            "username": f"staging-{uuid.uuid4().hex[:10]}",
            "email": email,
            "password": TEST_PASSWORD,
            "tenant_id": tenant_id,
            "first_name": "Staging",
            "last_name": "User",
            "display_name": "Staging User",
            "phone": "+254700000003",
        },
    )
    assert response.status_code == 201, response.get_data(as_text=True)
    assert "verification_token" not in response.get_json()
    _clean_user_email(email, tenant_id)


def _retired_partner_management_test_is_cross_tenant_scoped_and_requires_ready_accounts():
    email = f"partner-account-{uuid.uuid4().hex}@example.com"
    tenant_id = f"partner-tenant-{uuid.uuid4().hex[:12]}"
    user_id = f"partner-user-{uuid.uuid4().hex[:12]}"
    with SessionLocal() as session:
        session.add(UserAccount(
            id=user_id,
            tenant_id=tenant_id,
            username=email,
            email=email,
            roles=["admin"],
            permissions=[],
            attributes={"email_verified": True, "onboarding_completed": True},
            status="active",
        ))
        session.commit()

    platform_admin = User(
        user_id="partner-platform-admin",
        username="partner-platform-admin",
        tenant_id="platform-system",
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
    )
    with app.test_request_context(
        "/auth/onboarding/admin/partners",
        method="POST",
        headers={"Authorization": "Bearer test"},
        json={"tenant_id": tenant_id, "email": email.upper(), "display_name": "Referral Partner"},
    ):
        g.user = platform_admin
        response, status = onboarding_workflow_routes.create_onboarding_partner()
    assert status == 201
    partner_id = response.get_json()["partner"]["id"]

    with SessionLocal() as session:
        partner = session.query(OnboardingPartner).filter_by(id=partner_id).one()
        assert partner.tenant_id == tenant_id
        assert partner.user_id == user_id

    with app.test_request_context(
        "/auth/onboarding/admin/partners",
        method="GET",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = platform_admin
        response, status = onboarding_workflow_routes.list_onboarding_partners()
    assert status == 200
    assert any(item["id"] == partner_id and item["tenant_id"] == tenant_id for item in response.get_json()["items"])

    with app.test_request_context(
        f"/auth/onboarding/admin/partners/{partner_id}",
        method="PATCH",
        headers={"Authorization": "Bearer test"},
        json={"status": "active"},
    ):
        g.user = platform_admin
        response, status = onboarding_workflow_routes.update_onboarding_partner(partner_id)
    assert status == 200
    assert response.get_json()["status"] == "active"

    partner_user = User(
        user_id=user_id,
        username=email,
        tenant_id=tenant_id,
        roles=["partner"],
        permissions=[],
    )
    with app.test_request_context(
        "/auth/onboarding/partner/referrals",
        method="POST",
        headers={"Authorization": "Bearer test"},
        json={},
    ):
        g.user = partner_user
        response, status = onboarding_workflow_routes.create_partner_referral()
    assert status == 201
    referral = response.get_json()
    assert referral["path"].startswith("/refer/")
    referral_id = referral["id"]
    referral_code = referral["code"]

    with app.test_request_context(f"/auth/onboarding/referrals/{referral_code}"):
        response, status = onboarding_workflow_routes.validate_partner_referral(referral_code)
    assert status == 200
    assert response.get_json()["partner_name"] == "Referral Partner"
    assert response.get_json()["source"] == "PARTNER_REFERRAL"

    with app.test_request_context(
        f"/auth/onboarding/partner/referrals/{referral_id}/revoke",
        method="POST",
        headers={"Authorization": "Bearer test"},
        json={},
    ):
        g.user = partner_user
        response, status = onboarding_workflow_routes.revoke_partner_referral(referral_id)
    assert status == 200
    assert response.get_json()["status"] == "revoked"
    with app.test_request_context(f"/auth/onboarding/referrals/{referral_code}"):
        _response, revoked_status = onboarding_workflow_routes.validate_partner_referral(referral_code)
    assert revoked_status == 404

    with app.test_request_context(
        "/auth/onboarding/admin/partners",
        method="POST",
        headers={"Authorization": "Bearer test"},
        json={"tenant_id": "another-tenant", "email": email, "display_name": "Wrong Tenant"},
    ):
        g.user = platform_admin
        _response, missing_status = onboarding_workflow_routes.create_onboarding_partner()
    assert missing_status == 404

    unready_email = f"unready-partner-{uuid.uuid4().hex}@example.com"
    unready_tenant = f"unready-tenant-{uuid.uuid4().hex[:12]}"
    with SessionLocal() as session:
        session.add(UserAccount(
            id=f"unready-user-{uuid.uuid4().hex[:12]}",
            tenant_id=unready_tenant,
            username=unready_email,
            email=unready_email,
            roles=["admin"],
            permissions=[],
            attributes={"email_verified": False, "onboarding_completed": False},
            status="active",
        ))
        session.commit()
    with app.test_request_context(
        "/auth/onboarding/admin/partners",
        method="POST",
        headers={"Authorization": "Bearer test"},
        json={"tenant_id": unready_tenant, "email": unready_email, "display_name": "Unready Partner"},
    ):
        g.user = platform_admin
        _response, not_ready_status = onboarding_workflow_routes.create_onboarding_partner()
    assert not_ready_status == 409

    tenant_admin = User(
        user_id="tenant-admin",
        username="tenant-admin",
        tenant_id=tenant_id,
        roles=["owner"],
        permissions=[],
    )
    with app.test_request_context(
        "/auth/onboarding/admin/partners",
        method="GET",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = tenant_admin
        _response, denied_status = onboarding_workflow_routes.list_onboarding_partners()
    assert denied_status == 403

    with SessionLocal() as session:
        session.query(PartnerReferral).filter_by(partner_id=partner_id).delete(synchronize_session=False)
        session.query(OnboardingPartner).filter_by(id=partner_id).delete(synchronize_session=False)
        session.commit()
    _clean_user_email(email, tenant_id)
    _clean_user_email(unready_email, unready_tenant)


def test_onboarding_application_submission_is_persisted_and_tenant_isolated(client, monkeypatch):
    import background_tasks
    import json
    import r2_storage

    from pesaguard_backend_pipeline.data_protection import decrypt_value, encrypt_value

    class FakeOnboardingR2Store:
        def __init__(self):
            self.objects = {}

        def put(self, object_key, content, content_type):
            self.objects[object_key] = content

        def get(self, object_key):
            return self.objects[object_key]

        def delete(self, object_key):
            self.objects.pop(object_key, None)

    monkeypatch.setenv("PESAGUARD_DOCUMENT_STORAGE", "r2")
    monkeypatch.setenv("CLOUDFLARE_R2_ACCOUNT_ID", "a" * 32)
    monkeypatch.setenv("CLOUDFLARE_R2_ACCESS_KEY_ID", "test-access")
    monkeypatch.setenv("CLOUDFLARE_R2_SECRET_ACCESS_KEY", "test-secret")
    monkeypatch.setenv("CLOUDFLARE_R2_BUCKET", "pesaguard-test")
    monkeypatch.setattr(r2_storage, "R2ObjectStore", FakeOnboardingR2Store)
    queue_result = {"status": "queued", "job_id": "job-onboarding-test"}
    monkeypatch.setattr(
        background_tasks,
        "enqueue_onboarding_submission",
        lambda *_args: dict(queue_result),
    )
    agreement_configs = {
        "PESAGUARD_ONBOARDING_TERMS": ("2026-12-01", "https://www.pesaguard.co.ke/legal/terms"),
        "PESAGUARD_ONBOARDING_PRIVACY": ("2026-12-01", "https://www.pesaguard.co.ke/legal/privacy"),
        "PESAGUARD_ONBOARDING_DPA": ("2026-12-01", "https://www.pesaguard.co.ke/legal/dpa"),
    }
    for prefix, (version, url) in agreement_configs.items():
        monkeypatch.delenv(f"{prefix}_VERSION", raising=False)
        monkeypatch.delenv(f"{prefix}_URL", raising=False)

    email = f"application-{uuid.uuid4().hex}@example.com"
    tenant_id = f"application-{uuid.uuid4().hex[:8]}"
    username = f"application-{uuid.uuid4().hex[:12]}"
    registration = client.post(
        "/auth/register",
        json={
            "username": username,
            "email": email,
            "password": TEST_PASSWORD,
            "tenant_id": tenant_id,
            "first_name": "Application",
            "last_name": "Owner",
            "display_name": "Application Owner",
            "phone": "+254700000011",
        },
    )
    assert registration.status_code == 201
    verified = client.post(
        "/auth/verify-email",
        json={
            "email": email,
            "token": registration.get_json()["verification_token"],
            "tenant_id": tenant_id,
        },
    )
    assert verified.status_code == 200
    login = client.post(
        "/auth/login",
        json={"username": email, "password": TEST_PASSWORD, "tenant_id": tenant_id},
    )
    assert login.status_code == 200
    headers = {"Authorization": f"Bearer {login.get_json()['access_token']}"}
    unavailable = client.post(
        "/auth/onboarding/submissions",
        headers={**headers, "Idempotency-Key": "missing-legal-12345678"},
        json={"organization_id": "organization-not-created", "agreements": []},
    )
    assert unavailable.status_code == 503
    assert unavailable.get_json()["error"]["code"] == "legal_documents_unavailable"
    for prefix, (version, url) in agreement_configs.items():
        monkeypatch.setenv(f"{prefix}_VERSION", version)
        monkeypatch.setenv(f"{prefix}_URL", url)

    organization_data = {
        "organization_name": "Application Organization",
        "organization_type": "SACCO",
        "registration_number": f"REG-{uuid.uuid4().hex[:10]}",
        "registration_status": "Yes",
        "registration_country": "Kenya",
        "registration_authority": "Business Registration Service",
        "tax_identifier": "A123456789B",
        "business_email": email,
        "contact_phone": "+254700000011",
        "industry": "Financial Services",
        "region": "Nairobi",
        "city": "Nairobi",
        "physical_address": "1 Sample Road",
        "workspace_name": "Application Workspace",
        "workspace_slug": f"application-{uuid.uuid4().hex[:8]}",
        "default_currency": "KES",
        "time_zone": "Africa/Nairobi",
    }
    saved = client.post(
        "/auth/onboarding/progress",
        headers=headers,
        json={"current_step": "organization", "data": organization_data},
    )
    assert saved.status_code == 200, saved.get_data(as_text=True)
    organization_id = saved.get_json()["organization_id"]
    verification_saved = client.post(
        "/auth/onboarding/progress",
        headers=headers,
        json={
            "current_step": "verification",
            "data": {"license_sector": "not_applicable", "submitter_is_director": True},
        },
    )
    assert verification_saved.status_code == 200, verification_saved.get_data(as_text=True)
    review_saved = client.post(
        "/auth/onboarding/progress",
        headers=headers,
        json={"current_step": "review", "data": {"terms_accepted": True}},
    )
    assert review_saved.status_code == 200, review_saved.get_data(as_text=True)

    pdf_content = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF"
    for document_type in (
        "certificate_of_incorporation",
        "beneficial_ownership_disclosure",
        "kra_pin_certificate",
        "authorized_signatory_id",
    ):
        uploaded = client.post(
            "/auth/onboarding/verification-documents",
            headers=headers,
            data={
                "document_type": document_type,
                "file": (BytesIO(pdf_content), f"{document_type}.pdf", "application/pdf"),
            },
        )
        assert uploaded.status_code == 201, uploaded.get_data(as_text=True)

    assisted_case_id = f"assist-application-{uuid.uuid4().hex[:12]}"
    invitation_id = f"invite-application-{uuid.uuid4().hex[:12]}"
    user_id = login.get_json()["user"]["id"]
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).one()
        attributes = dict(account.attributes or {})
        attributes.update({
            "assisted_case_id": assisted_case_id,
            "invitation_id": invitation_id,
            "onboarding_method": "ASSISTED",
        })
        attributes["organization_verification"] = {
            "status": "review_required",
            "policy_version": "test-policy",
        }
        account.attributes = attributes
        organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).one()
        organization.onboarding_method = "ASSISTED"
        session.add(AssistedOnboardingCase(
            id=assisted_case_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            assigned_to_user_id="application-operations-actor",
            created_by_user_id="application-operations-actor",
            invitation_id=invitation_id,
            status="in_progress",
            encrypted_details=encrypt_value(json.dumps({
                "organization_name": organization_data["organization_name"],
                "administrator_email": email,
            })),
            created_at=datetime.now(UTC),
            updated_at=datetime.now(UTC),
        ))
        session.add(OrganizationInvitation(
            id=invitation_id, tenant_id=tenant_id, organization_id=organization_id,
            assisted_case_id=assisted_case_id, email=email, role="admin", invitation_type="onboarding_admin",
            purpose="ASSISTED_ONBOARDING_ADMIN", status="accepted", accepted_by_user_id=user_id,
            invited_by_user_id="application-operations-actor", token_digest=hashlib.sha256(invitation_id.encode()).hexdigest(),
            expires_at=datetime.now(UTC) + timedelta(days=1), accepted_at=datetime.now(UTC),
        ))
        session.commit()

    operations_user = User(
        user_id="application-operations-actor",
        username="application-operations-actor",
        tenant_id=tenant_id,
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
    )
    with monkeypatch.context() as operations_auth:
        operations_auth.setattr(
            AuthRBAC,
            "verify_token",
            classmethod(lambda _cls, _token: operations_user),
        )
        operations_auth.setattr(
            AuthRBAC,
            "check_permission",
            classmethod(lambda _cls, principal, permission: permission in principal.permissions),
        )
        unauthorized_assisted_document = client.post(
            f"/auth/onboarding/admin/assisted-cases/{assisted_case_id}/documents",
            headers={"Authorization": "Bearer assisted-application-operations"},
            data={
                "document_type": "authorized_signatory_id",
                "file": (
                    BytesIO(pdf_content),
                    "unauthorized-signatory-id.pdf",
                    "application/pdf",
                ),
            },
        )
        assert unauthorized_assisted_document.status_code == 403
        assert unauthorized_assisted_document.get_json()["error"]["code"] == "document_assistance_not_authorized"
    consent = client.post(
        "/auth/onboarding/representative-document-assistance",
        headers=headers,
        json={"authorized": True},
    )
    assert consent.status_code == 200, consent.get_data(as_text=True)
    assert consent.get_json()["authorized"] is True
    with monkeypatch.context() as operations_auth:
        operations_auth.setattr(
            AuthRBAC,
            "verify_token",
            classmethod(lambda _cls, _token: operations_user),
        )
        operations_auth.setattr(
            AuthRBAC,
            "check_permission",
            classmethod(lambda _cls, principal, permission: permission in principal.permissions),
        )
        assisted_document = client.post(
            f"/auth/onboarding/admin/assisted-cases/{assisted_case_id}/documents",
            headers={"Authorization": "Bearer assisted-application-operations"},
            data={
                "document_type": "authorized_signatory_id",
                "file": (
                    BytesIO(pdf_content),
                    "assisted-signatory-id.pdf",
                    "application/pdf",
                ),
            },
        )
        assert assisted_document.status_code == 201, assisted_document.get_data(as_text=True)
    assisted_document_id = assisted_document.get_json()["document"]["id"]
    with SessionLocal() as session:
        uploaded_document = session.query(OnboardingEvidenceDocument).filter_by(
            id=assisted_document_id,
            tenant_id=tenant_id,
        ).one()
        assert uploaded_document.verification_status == "UPLOADED"
    revoked = client.post(
        "/auth/onboarding/representative-document-assistance",
        headers={**headers, "Idempotency-Key": "revoke-document-assistance-12345"},
        json={"authorized": False},
    )
    assert revoked.status_code == 200
    assert revoked.get_json()["authorized"] is False
    with monkeypatch.context() as revoked_document_auth:
        revoked_document_auth.setattr(
            AuthRBAC,
            "verify_token",
            classmethod(lambda _cls, _token: operations_user),
        )
        revoked_document_auth.setattr(
            AuthRBAC,
            "check_permission",
            classmethod(lambda _cls, principal, permission: permission in principal.permissions),
        )
        unavailable_documents = client.get(
            f"/auth/onboarding/admin/assisted-cases/{assisted_case_id}/documents",
            headers={"Authorization": "Bearer assisted-application-operations"},
        )
        assert unavailable_documents.status_code == 403
        assert unavailable_documents.get_json()["error"]["code"] == "document_assistance_not_authorized"

    agreements = [
        {"id": "terms_of_service", "version": "2026-12-01"},
        {"id": "privacy_policy", "version": "2026-12-01"},
        {"id": "data_processing_agreement", "version": "2026-12-01"},
    ]
    with monkeypatch.context() as invalid_requirements:
        invalid_requirements.setenv("PESAGUARD_ONBOARDING_DOCUMENT_REQUIREMENTS", "{invalid")
        unavailable_review = client.get(
            f"/auth/onboarding/review/{organization_id}",
            headers=headers,
        )
        assert unavailable_review.status_code == 503
        assert unavailable_review.get_json()["error"]["code"] == "document_requirements_unavailable"
    review = client.get(
        f"/auth/onboarding/review/{organization_id}",
        headers=headers,
    )
    assert review.status_code == 200, review.get_data(as_text=True)
    assert review.get_json()["can_submit"] is True
    application_version = review.get_json()["application_version"]
    assert len(application_version) == 64
    assert review.get_json()["onboarding_method"] == "ASSISTED"
    assert review.get_json()["mpesa"]["selected"] is False
    assert all(agreement["available"] for agreement in review.get_json()["agreements"])
    assert "consumer_secret" not in review.get_data(as_text=True).lower()

    unconfirmed_submission = client.post(
        "/auth/onboarding/submissions",
        headers={**headers, "Idempotency-Key": "application-unconfirmed-12345"},
        json={"organization_id": organization_id, "agreements": agreements},
    )
    assert unconfirmed_submission.status_code == 409
    assert unconfirmed_submission.get_json()["error"]["code"] == "applicant_confirmation_required"
    stale_confirmation = client.post(
        "/auth/onboarding/submissions",
        headers={**headers, "Idempotency-Key": "application-stale-12345678"},
        json={
            "organization_id": organization_id,
            "agreements": agreements,
            "confirmed_application_version": "0" * 64,
        },
    )
    assert stale_confirmation.status_code == 409
    assert stale_confirmation.get_json()["error"]["code"] == "application_changed_since_confirmation"

    queue_result.update({"status": "failed"})
    failed_queue = client.post(
        "/auth/onboarding/submissions",
        headers={**headers, "Idempotency-Key": "application-failure-12345678"},
        json={
            "organization_id": organization_id,
            "agreements": agreements,
            "confirmed_application_version": application_version,
        },
    )
    assert failed_queue.status_code == 503
    with SessionLocal() as session:
        failed_submission = session.query(OnboardingSubmission).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).one()
        assert failed_submission.status == "queue_failed"
        failed_account = session.query(UserAccount).filter_by(
            id=user_id,
            tenant_id=tenant_id,
        ).one()
        failed_attributes = dict(failed_account.attributes or {})
        assert failed_attributes.get("onboarding_completed") is False
        assert failed_attributes.get("onboarding_current_step") == "review"
        assert failed_attributes["onboarding_activation"]["status"] == "DRAFT"
        assert failed_attributes["onboarding_completion"]["status"] == "QUEUE_FAILED"
        failed_organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).one()
        assert failed_organization.status == "draft"
        assert failed_organization.settings["onboarding_state"]["current_step"] == "review"
        assert failed_organization.settings.get("activation") is None

    queue_result.update({"status": "queued"})
    submission = client.post(
        "/auth/onboarding/submissions",
        headers={**headers, "Idempotency-Key": "application-submit-12345678"},
        json={
            "organization_id": organization_id,
            "agreements": agreements,
            "confirmed_application_version": application_version,
        },
    )
    assert submission.status_code == 202, submission.get_data(as_text=True)
    reference = submission.get_json()["application_reference"]

    with SessionLocal() as session:
        submitted_account = session.query(UserAccount).filter_by(
            id=user_id,
            tenant_id=tenant_id,
        ).one()
        assert dict(submitted_account.attributes or {}).get("onboarding_completed") is True
        submitted_organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).one()
        assert submitted_organization.status == "pending_verification"
        assert submitted_organization.settings["activation"]["status"] == "PENDING_VERIFICATION"

    status = client.get("/auth/onboarding", headers=headers)
    assert status.status_code == 200
    status_body = status.get_json()
    assert status_body["onboarding_required"] is False
    assert status_body["current_step"] == "complete"
    assert status_body["activation_status"] == "PENDING_VERIFICATION"
    assert status_body["completion_percentage"] == 100
    assert status_body["application"]["reference"] == reference
    assert status_body["application"]["status"] == "SUBMITTED"
    assert status_body["application"]["legacy_status"] == "queued"
    assert status_body["application"]["organization_verification_status"] == "SUBMITTED"

    with SessionLocal() as session:
        persisted = session.query(OnboardingSubmission).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            application_reference=reference,
        ).one()
        acceptances = session.query(OnboardingAgreementAcceptance).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            submission_id=persisted.id,
        ).all()
        assert persisted.status == "queued"
        assert {acceptance.agreement_id for acceptance in acceptances} == {
            "terms_of_service",
            "privacy_policy",
            "data_processing_agreement",
        }
        confirmation_event = session.query(OnboardingTimelineEvent).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            submission_id=persisted.id,
            event_type="applicant_application_confirmed",
        ).order_by(OnboardingTimelineEvent.created_at.desc()).first()
        assert confirmation_event is not None
        assert confirmation_event.actor_user_id == user_id
        assert confirmation_event.details["application_version"] == application_version
        latest_revision = session.query(OnboardingSubmissionRevision).filter_by(
            tenant_id=tenant_id,
            submission_id=persisted.id,
        ).order_by(OnboardingSubmissionRevision.revision_number.desc()).first()
        revision_snapshot = decrypt_value(latest_revision.encrypted_snapshot)
        assert revision_snapshot["applicant_confirmation"]["applicant_user_id"] == user_id
        assert revision_snapshot["applicant_confirmation"]["application_version"] == application_version
        submission_id = persisted.id

    import api_core_jobs
    import reconciliation_job

    monkeypatch.setattr(reconciliation_job, "AuditSession", SessionLocal)
    worker_result = api_core_jobs.process_onboarding_submission(
        tenant_id,
        organization_id,
        submission_id,
    )
    assert worker_result["status"] == "submitted"
    submitted_status = client.get("/auth/onboarding", headers=headers).get_json()
    assert submitted_status["application"]["status"] == "SUBMITTED"
    assert submitted_status["application"]["legacy_status"] == "submitted"
    assert submitted_status["activation_status"] == "PENDING_VERIFICATION"
    with SessionLocal() as session:
        session.add(OnboardingTimelineEvent(
            id=f"onboard_internal_{uuid.uuid4().hex[:16]}",
            tenant_id=tenant_id,
            organization_id=organization_id,
            submission_id=submission_id,
            event_type="internal_review_note",
            visibility="internal",
            details={"reason": "Do not expose internal review notes."},
            idempotency_key=f"internal-review-note:{submission_id}",
            created_at=datetime.now(UTC),
        ))
        session.commit()
    application_detail = client.get(
        f"/auth/onboarding/submission/{reference}",
        headers=headers,
    )
    assert application_detail.status_code == 200
    application_timeline = application_detail.get_json()["timeline"]
    application_event_types = [event["event_type"] for event in application_timeline]
    assert "applicant_application_confirmed" in application_event_types
    assert "application_submitted" in application_event_types
    assert "internal_review_note" not in application_detail.get_data(as_text=True)
    assert "Do not expose internal review notes." not in application_detail.get_data(as_text=True)

    with SessionLocal() as session:
        notification = session.query(CommunicationNotification).filter_by(
            tenant_id=tenant_id,
            correlation_id=submission_id,
            template_id="onboarding.application_submission_confirmation",
        ).one()
        assert notification.status == "queued"
        assert "Application Organization" in notification.metadata_json["html"]
        assert reference in notification.metadata_json["html"]
        assert "Track Application Progress" in notification.metadata_json["html"]
        assert "https://app.pesaguard.co.ke/onboarding/status" in notification.metadata_json["html"]
        assert "consumer_secret" not in notification.metadata_json["html"]
        email_notification_id = notification.id

    from communications.core.exceptions import TransientCommunicationError
    from communications.core.interfaces import ProviderMessage
    from communications.webhooks import process_resend_delivery_event
    from communications.worker import process_outbox_once

    class FailingEmailProvider:
        def send(self, _request):
            raise TransientCommunicationError(
                "transactional email delivery failed",
                code="PROVIDER_UNAVAILABLE",
            )

    with SessionLocal() as session:
        # The lifecycle can enqueue other valid notifications. Keep this
        # receipt-specific retry exercise scoped to its own outbox entry.
        other_outbox_availability = {}
        other_pending = session.query(CommunicationOutboxEntry).filter(
            CommunicationOutboxEntry.notification_id != email_notification_id,
            CommunicationOutboxEntry.status.in_(("pending", "retrying", "leased")),
        ).all()
        for entry in other_pending:
            other_outbox_availability[entry.id] = entry.available_at
            entry.available_at = datetime.now(UTC) + timedelta(days=1)
        session.flush()
        assert process_outbox_once(
            session,
            provider_factory=FailingEmailProvider,
            publish_events=False,
        ) == 1
        notification = session.query(CommunicationNotification).filter_by(
            id=email_notification_id,
        ).one()
        assert notification.status == "retrying"
        persisted = session.query(OnboardingSubmission).filter_by(id=submission_id).one()
        assert persisted.status == "submitted"
        outbox = session.query(CommunicationOutboxEntry).filter_by(
            notification_id=email_notification_id,
        ).one()
        outbox.available_at = datetime.now(UTC) - timedelta(seconds=1)
        session.commit()

    class AcceptedEmailProvider:
        def send(self, _request):
            return ProviderMessage(
                provider="resend",
                provider_message_id="resend-application-test",
                status="accepted",
            )

    with SessionLocal() as session:
        assert process_outbox_once(
            session,
            provider_factory=AcceptedEmailProvider,
            publish_events=False,
        ) == 1
        notification = session.query(CommunicationNotification).filter_by(
            id=email_notification_id,
        ).one()
        assert notification.status == "accepted"
        assert notification.provider == "resend"
        webhook_result = process_resend_delivery_event(
            session,
            provider_event_id="evt-application-delivered",
            event_type="email.delivered",
            payload={"data": {"email_id": "resend-application-test"}},
            raw_body=b'{"type":"email.delivered","data":{"email_id":"resend-application-test"}}',
        )
        assert webhook_result["delivery_status"] == "delivered"
        persisted = session.query(OnboardingSubmission).filter_by(id=submission_id).one()
        assert persisted.status == "submitted"
        for entry_id, available_at in other_outbox_availability.items():
            session.get(CommunicationOutboxEntry, entry_id).available_at = available_at
        session.commit()

    with SessionLocal() as session:
        persisted = session.query(OnboardingSubmission).filter_by(id=submission_id).one()
        workflow = session.query(OrganizationApproval).filter_by(
            id=persisted.activation_workflow_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).one()
        persisted.status = "needs_information"
        workflow.status = "needs_information"
        workflow.reason = "Please provide an updated organization contact number."
        session.commit()

    needs_information = client.get("/auth/onboarding", headers=headers)
    assert needs_information.status_code == 200
    assert needs_information.get_json()["application"]["review_message"] == (
        "Please provide an updated organization contact number."
    )
    saved_correction = client.post(
        "/auth/onboarding/progress",
        headers=headers,
        json={
            "current_step": "organization",
            "data": {"contact_phone": "+254700000019"},
        },
    )
    assert saved_correction.status_code == 200, saved_correction.get_data(as_text=True)
    updated_review = client.get(
        f"/auth/onboarding/review/{organization_id}",
        headers=headers,
    )
    assert updated_review.status_code == 200
    updated_application_version = updated_review.get_json()["application_version"]
    assert updated_application_version != application_version
    stale_resubmission = client.post(
        "/auth/onboarding/submissions",
        headers={**headers, "Idempotency-Key": "application-stale-resubmit-1234"},
        json={
            "organization_id": organization_id,
            "agreements": agreements,
            "confirmed_application_version": application_version,
        },
    )
    assert stale_resubmission.status_code == 409
    assert stale_resubmission.get_json()["error"]["code"] == "application_changed_since_confirmation"
    queue_result.update({"status": "failed"})
    failed_resubmission = client.post(
        "/auth/onboarding/submissions",
        headers={**headers, "Idempotency-Key": "application-resubmit-failed-1234"},
        json={
            "organization_id": organization_id,
            "agreements": agreements,
            "confirmed_application_version": updated_application_version,
        },
    )
    assert failed_resubmission.status_code == 503
    with SessionLocal() as session:
        failed_resubmitted_application = session.query(OnboardingSubmission).filter_by(
            id=submission_id,
            tenant_id=tenant_id,
        ).one()
        assert failed_resubmitted_application.status == "queue_failed"
        assert failed_resubmitted_application.metadata_json["queue_failure_from_action_required"] is True
        account = session.query(UserAccount).filter_by(
            id=user_id,
            tenant_id=tenant_id,
        ).one()
        assert account.attributes["onboarding_completed"] is True
        assert account.attributes["onboarding_current_step"] == "complete"
        assert account.attributes["onboarding_activation"]["status"] == "PENDING_VERIFICATION"
        assert account.attributes["onboarding_completion"]["completed_at"]
        organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).one()
        assert organization.status == "draft"
        assert organization.settings["activation"]["status"] == "PENDING_VERIFICATION"

    queue_result.update({"status": "queued"})
    resubmitted = client.post(
        "/auth/onboarding/submissions",
        headers={**headers, "Idempotency-Key": "application-resubmit-12345678"},
        json={
            "organization_id": organization_id,
            "agreements": agreements,
            "confirmed_application_version": updated_application_version,
        },
    )
    assert resubmitted.status_code == 202, resubmitted.get_data(as_text=True)
    duplicate_resubmission = client.post(
        "/auth/onboarding/submissions",
        headers={**headers, "Idempotency-Key": "application-resubmit-12345678"},
        json={
            "organization_id": organization_id,
            "agreements": agreements,
            "confirmed_application_version": updated_application_version,
        },
    )
    assert duplicate_resubmission.status_code == 200
    with SessionLocal() as session:
        persisted = session.query(OnboardingSubmission).filter_by(id=submission_id).one()
        assert persisted.status == "queued"
        assert persisted.submitted_at is None

    resubmission_result = api_core_jobs.process_onboarding_submission(
        tenant_id,
        organization_id,
        submission_id,
    )
    assert resubmission_result["status"] == "submitted"
    with SessionLocal() as session:
        persisted = session.query(OnboardingSubmission).filter_by(id=submission_id).one()
        assert persisted.onboarding_method == "ASSISTED"
        assert persisted.assisted_case_id == assisted_case_id
        revisions = session.query(OnboardingSubmissionRevision).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            submission_id=submission_id,
        ).order_by(OnboardingSubmissionRevision.revision_number.asc()).all()
        assert [revision.revision_number for revision in revisions] == [1, 2, 3, 4]
        assert [revision.status for revision in revisions] == [
            "QUEUE_FAILED",
            "SUBMITTED",
            "QUEUE_FAILED",
            "SUBMITTED",
        ]
        snapshots = [decrypt_value(revision.encrypted_snapshot) for revision in revisions]
        assert snapshots[1]["onboarding_data"]["contact_phone"] == "+254700000011"
        assert snapshots[2]["onboarding_data"]["contact_phone"] == "+254700000019"
        assert snapshots[3]["onboarding_data"]["contact_phone"] == "+254700000019"
        accepted_agreements = {item["id"]: item["version"] for item in agreements}
        assert all(item["agreements"] == accepted_agreements for item in snapshots)
        assert all(item["documents"] for item in snapshots)
        assert any(
            document["id"] == assisted_document_id
            and document["document_type"] == "authorized_signatory_id"
            for document in snapshots[1]["documents"]
        )
    resubmitted_detail = client.get(
        f"/auth/onboarding/submission/{reference}",
        headers=headers,
    )
    resubmitted_event_types = [
        event["event_type"] for event in resubmitted_detail.get_json()["timeline"]
    ]
    assert resubmitted_event_types.count("applicant_application_confirmed") == 4
    assert "application_submitted" in resubmitted_event_types
    assert "application_resubmitted" in resubmitted_event_types
    with SessionLocal() as session:
        notifications = session.query(CommunicationNotification).filter_by(
            tenant_id=tenant_id,
            correlation_id=submission_id,
            template_id="onboarding.application_submission_confirmation",
        ).order_by(CommunicationNotification.created_at.asc()).all()
        assert len(notifications) == 2
        assert "updated organization application" in notifications[-1].metadata_json["subject"].lower()

    platform_admin = User(
        user_id=f"onboarding-platform-admin-{uuid.uuid4().hex[:8]}",
        username="onboarding-platform-admin",
        tenant_id="platform-system",
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
    )
    with app.test_request_context(
        f"/auth/onboarding/admin/organizations/{organization_id}/provisioning",
        method="GET",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = platform_admin
        provisioning_status, status_code = onboarding_workflow_routes.onboarding_provisioning_status(organization_id)
    assert status_code == 200
    assert provisioning_status.get_json()["application_status"] == "SUBMITTED"

    with SessionLocal() as session:
        persisted = session.query(OnboardingSubmission).filter_by(id=submission_id).one()
        persisted.application_status = "APPROVED"
        persisted.status = "approved"
        record_approval(session, persisted, reviewer_id=platform_admin.user_id)
        session.commit()
    activate_workspace = onboarding_workflow_routes._activate_workspace
    monkeypatch.setattr(onboarding_workflow_routes, "_activate_workspace", lambda *_args: False)
    with app.test_request_context(
        f"/auth/onboarding/admin/organizations/{organization_id}/provisioning/retry",
        method="POST",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = platform_admin
        failed_retry, status_code = onboarding_workflow_routes.retry_onboarding_provisioning(organization_id)
    assert status_code == 409
    assert failed_retry.get_json()["application_status"] == "PROVISIONING_FAILED"

    with SessionLocal() as session:
        persisted = session.query(OnboardingSubmission).filter_by(id=submission_id).one()
        persisted.organization_verification_status = "VERIFIED"
        owner = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).one()
        attributes = dict(owner.attributes or {})
        attributes["organization_verification"] = {"status": "verified"}
        owner.attributes = attributes
        organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).one()
        organization.owner_user_id = owner.id
        session.commit()
    monkeypatch.setattr(onboarding_workflow_routes, "_activate_workspace", activate_workspace)
    with app.test_request_context(
        f"/auth/onboarding/admin/organizations/{organization_id}/provisioning/retry",
        method="POST",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = platform_admin
        provisioning_retry, status_code = onboarding_workflow_routes.retry_onboarding_provisioning(organization_id)
    assert status_code == 200
    assert provisioning_retry.get_json()["application_status"] == "ACTIVE"
    assert provisioning_retry.get_json()["provisioning_status"] == "ACTIVE"
    with SessionLocal() as session:
        job = session.query(OnboardingProvisioningJob).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).one()
        assert job.attempt_count == 2
        assert job.status == "completed"
        steps = session.query(OnboardingProvisioningStep).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            job_id=job.id,
            attempt_number=2,
        ).order_by(OnboardingProvisioningStep.step_order.asc()).all()
        assert [step.step_key for step in steps] == [
            "organization_validation",
            "administrator_membership",
            "tenant_defaults",
            "tenant_activation",
            "activation_notification",
            "provisioning_completion",
        ]
        assert all(step.status == "completed" for step in steps)
        assert all(step.step_order > 0 for step in steps)

    foreign_email = f"foreign-application-{uuid.uuid4().hex}@example.com"
    foreign_tenant = f"foreign-app-{uuid.uuid4().hex[:8]}"
    foreign_username = f"foreign-app-{uuid.uuid4().hex[:12]}"
    foreign_registration = client.post(
        "/auth/register",
        json={
            "username": foreign_username,
            "email": foreign_email,
            "password": TEST_PASSWORD,
            "tenant_id": foreign_tenant,
            "first_name": "Foreign",
            "last_name": "Owner",
            "display_name": "Foreign Owner",
            "phone": "+254700000012",
        },
    )
    assert foreign_registration.status_code == 201
    foreign_verification = client.post(
        "/auth/verify-email",
        json={
            "email": foreign_email,
            "token": foreign_registration.get_json()["verification_token"],
            "tenant_id": foreign_tenant,
        },
    )
    assert foreign_verification.status_code == 200
    foreign_login = client.post(
        "/auth/login",
        json={"username": foreign_email, "password": TEST_PASSWORD, "tenant_id": foreign_tenant},
    )
    assert foreign_login.status_code == 200
    foreign_headers = {"Authorization": f"Bearer {foreign_login.get_json()['access_token']}"}

    foreign_review = client.get(
        f"/auth/onboarding/review/{organization_id}",
        headers=foreign_headers,
    )
    assert foreign_review.status_code == 404
    foreign_submission = client.get(
        f"/auth/onboarding/submission/{reference}",
        headers=foreign_headers,
    )
    assert foreign_submission.status_code == 404
    foreign_submit = client.post(
        "/auth/onboarding/submissions",
        headers={**foreign_headers, "Idempotency-Key": "foreign-submit-12345678"},
        json={"organization_id": organization_id, "agreements": agreements},
    )
    assert foreign_submit.status_code == 404


def test_register_verify_and_login(client):
    email = "newuser@example.com"
    tenant_id = "test-tenant"
    _clean_user_email(email, tenant_id)
    response = client.post(
        "/auth/register",
        json={
            "username": "newuser",
            "email": email,
            "password": TEST_PASSWORD,
            "tenant_id": tenant_id,
            "first_name": "New",
            "last_name": "User",
            "display_name": "New User",
            "phone": "+254700000001",
        },
    )
    assert response.status_code == 201, response.get_data(as_text=True)
    payload = response.get_json()
    assert payload["status"] == "NEW_REGISTRATION"
    assert payload["verificationSessionId"]
    assert payload["user"]["username"] == "newuser"
    assert payload["redirectTo"] == "/verify-email"
    assert payload["deliveryStatus"] == "SENT"
    assert "verification_token" in payload
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        identity = session.query(UserIdentity).filter_by(email=email, tenant_id=tenant_id).one()
        assert account.status == "pending_verification"
        assert account.attributes["email_verified"] is False
        assert identity.email_verified is False

    invalid_verification = client.post(
        "/auth/verify-email",
        json={"email": email, "token": "wrong-token", "tenant_id": tenant_id},
    )
    assert invalid_verification.status_code == 400
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        assert account.attributes["email_verified"] is False

    verify_response = client.post(
        "/auth/verify-email",
        json={"email": email, "token": payload["verification_token"], "tenant_id": tenant_id},
    )
    assert verify_response.status_code == 200, verify_response.get_data(as_text=True)
    with SessionLocal() as session:
        identity = session.query(UserIdentity).filter_by(email=email, tenant_id=tenant_id).one()
        assert identity.external_id
        assert identity.email_verified is True
        assert identity.email_verified_at is not None
        assert identity.first_name == "New"
        assert identity.last_name == "User"
        assert identity.display_name == "New User"
        assert identity.phone == "+254700000001"
        assert identity.status == "ACTIVE"


def test_unverified_login_requires_step_up_and_valid_email_code(client):
    email = f"unverified-login-{uuid.uuid4().hex}@example.com"
    tenant_id = f"unverified-login-{uuid.uuid4().hex[:8]}"
    _clean_user_email(email, tenant_id)
    registration = client.post(
        "/auth/register",
        json={
            "username": email,
            "email": email,
            "password": TEST_PASSWORD,
            "tenant_id": tenant_id,
        },
    )
    assert registration.status_code == 201
    verification_code = registration.get_json()["verification_token"]

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        account.status = "active"
        session.commit()

    login = client.post(
        "/auth/login",
        json={"username": email, "password": TEST_PASSWORD, "tenant_id": tenant_id},
    )
    assert login.status_code == 403
    login_payload = login.get_json()
    assert login_payload["error"] == "email_verification_required"
    assert login_payload["status"] == "LOGIN_REQUIRES_VERIFICATION"
    assert login_payload["redirectTo"] == "/verify-email"
    assert login_payload["verification_session_id"]
    assert login_payload["deliveryStatus"] == "SENT"

    step_up = client.post(
        "/auth/session-step-up",
        json={"identifier": email, "tenant_id": tenant_id, "next": "/onboarding"},
    )
    assert step_up.status_code == 202
    assert step_up.get_json()["delivery_status"] == "SENT"

    invalid_code = "000000" if verification_code != "000000" else "000001"
    invalid = client.post(
        "/auth/session-step-up/verify",
        json={"identifier": email, "tenant_id": tenant_id, "code": invalid_code},
    )
    assert invalid.status_code == 400
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        assert account.attributes["email_verified"] is False

    verified = client.post(
        "/auth/session-step-up/verify",
        json={"identifier": email, "tenant_id": tenant_id, "code": verification_code},
    )
    assert verified.status_code == 200
    assert verified.get_json()["email_verified"] is True
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        assert account.attributes["email_verified"] is True
    _clean_user_email(email, tenant_id)


def test_registration_delivery_failure_is_reported_and_can_be_retried_immediately(client, monkeypatch):
    email = f"resend-retry-{uuid.uuid4().hex}@example.com"
    tenant_id = f"resend-tenant-{uuid.uuid4().hex[:8]}"
    _clean_user_email(email, tenant_id)
    monkeypatch.setattr(
        advanced_features,
        "send_verification_otp_email",
        lambda **_kwargs: SimpleNamespace(
            ok=False,
            error_code="EMAIL_DELIVERY_FAILED",
            error_reason="EMAIL_PROVIDER_ERROR",
        ),
    )
    monkeypatch.setattr(
        advanced_features,
        "send_resend_otp_email",
        lambda **_kwargs: SimpleNamespace(
            ok=True,
            message_id="resend-success",
            error_code=None,
            provider="resend",
            fallback_used=False,
        ),
    )

    registration = client.post(
        "/auth/register",
        json={
            "username": "resend-retry",
            "email": email,
            "password": TEST_PASSWORD,
            "tenant_id": tenant_id,
        },
    )
    assert registration.status_code == 201
    registration_payload = registration.get_json()
    assert registration_payload["delivery_status"] == "FAILED"
    assert registration_payload["cooldown_seconds"] == 0
    assert registration_payload["error_reason"] == "EMAIL_PROVIDER_ERROR"
    assert registration_payload["provider"] == "none"
    assert registration_payload["failureReason"] == "EMAIL_PROVIDER_ERROR"

    resent = client.post(
        "/auth/verify-email/resend",
        json={"email": email, "tenant_id": tenant_id},
    )
    assert resent.status_code == 202
    assert resent.get_json()["delivery_status"] == "SENT"
    assert resent.get_json()["cooldown_seconds"] == 60
    assert resent.get_json()["provider"] == "resend"
    _clean_user_email(email, tenant_id)


def test_verification_sends_welcome_once_and_login_alert_failure_does_not_block(client, monkeypatch):
    email = f"login-alert-{uuid.uuid4().hex}@example.com"
    username = f"login-alert-{uuid.uuid4().hex[:10]}"
    tenant_id = f"login-alert-tenant-{uuid.uuid4().hex[:8]}"
    _clean_user_email(email, tenant_id)
    welcome_calls = []
    login_alert_calls = []
    monkeypatch.setattr(
        advanced_features,
        "send_verification_otp_email",
        lambda **_kwargs: SimpleNamespace(ok=True, message_id="verification-message", error_code=None),
    )
    monkeypatch.setattr(
        advanced_features,
        "send_welcome_onboarding_email",
        lambda **kwargs: welcome_calls.append(kwargs) or SimpleNamespace(ok=True, message_id="welcome-message"),
    )
    monkeypatch.setattr(
        advanced_features,
        "send_new_login_detected_email",
        lambda **kwargs: login_alert_calls.append(kwargs) or SimpleNamespace(
            ok=False,
            error_code="EMAIL_DELIVERY_FAILED",
        ),
    )
    monkeypatch.setenv("PESAGUARD_TRUSTED_PROXY_COUNT", "1")
    monkeypatch.setenv("PESAGUARD_TRUSTED_PROXY_CIDRS", "127.0.0.1/32")
    monkeypatch.setenv("PESAGUARD_TRUSTED_FORWARDED_PROXY_CIDRS", "")
    monkeypatch.setenv("PESAGUARD_TRUST_GEO_HEADERS", "1")

    registration = client.post(
        "/auth/register",
        json={
            "username": username,
            "email": email,
            "password": TEST_PASSWORD,
            "tenant_id": tenant_id,
            "first_name": "Alex",
            "last_name": "Example",
            "display_name": "Alex Example",
        },
    )
    assert registration.status_code == 201
    token = registration.get_json()["verification_token"]
    verified = client.post(
        "/auth/verify-email",
        json={"email": email, "token": token, "tenant_id": tenant_id},
    )
    assert verified.status_code == 200
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        assert account.attributes["welcome_email_sent_at"]
        advanced_features._send_welcome_email_once(account)
    assert len(welcome_calls) == 1
    assert welcome_calls[0]["full_name"] == "Alex Example"
    assert welcome_calls[0]["user_id"] == registration.get_json()["user"]["id"]

    login = client.post(
        "/auth/login",
        headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/124.0",
            "X-Forwarded-For": "8.8.4.4",
            "CF-IPCountry": "KE",
        },
        json={"email": email, "password": TEST_PASSWORD, "tenant_id": tenant_id},
    )
    assert login.status_code == 200
    assert len(login_alert_calls) == 1
    observation = login_alert_calls[0]["observation"]
    assert observation.public_network_address == "8.8.4.4"
    assert observation.reported_client == "Chrome on Windows"
    assert "country" not in login_alert_calls[0]
    assert login_alert_calls[0]["occurred_at"].tzinfo is not None
    assert login_alert_calls[0]["login_event_id"] == login.get_json()["session_id"]
    _clean_user_email(email, tenant_id)


def test_email_verification_lockout_sends_one_security_alert(client, monkeypatch):
    email = f"otp-lockout-{uuid.uuid4().hex}@example.com"
    username = f"otp-lockout-{uuid.uuid4().hex[:10]}"
    tenant_id = f"otp-lockout-tenant-{uuid.uuid4().hex[:8]}"
    _clean_user_email(email, tenant_id)
    alerts = []
    monkeypatch.setattr(
        advanced_features,
        "send_verification_otp_email",
        lambda **_kwargs: SimpleNamespace(
            ok=True,
            message_id="verification-message",
            error_code=None,
        ),
    )
    monkeypatch.setattr(
        advanced_features,
        "send_excess_otp_attempts_email",
        lambda **kwargs: alerts.append(kwargs) or SimpleNamespace(ok=True, message_id="security-message"),
    )

    registration = client.post(
        "/auth/register",
        json={
            "username": username,
            "email": email,
            "password": TEST_PASSWORD,
            "tenant_id": tenant_id,
        },
    )
    assert registration.status_code == 201
    valid_code = registration.get_json()["verification_token"]
    wrong_code = "000000" if valid_code != "000000" else "000001"

    responses = [
        client.post(
            "/auth/verify-email",
            json={"email": email, "token": wrong_code, "tenant_id": tenant_id},
        )
        for _ in range(5)
    ]

    assert [response.status_code for response in responses] == [400, 400, 400, 400, 423]
    assert responses[-1].get_json()["error"] == "OTP_MAX_ATTEMPTS"
    assert len(alerts) == 1
    assert alerts[0]["to"] == email
    assert alerts[0]["purpose"] == "email verification"
    _clean_user_email(email, tenant_id)


def test_verified_account_requires_sign_in_again_after_session_expiry(client, monkeypatch):
    email = "stepup-user@example.com"
    username = "stepup-user"
    tenant_id = "test-tenant"
    _clean_user_email(email, tenant_id)

    registration = client.post(
        "/auth/register",
        json={
            "username": username,
            "email": email,
            "password": TEST_PASSWORD,
            "tenant_id": tenant_id,
            "first_name": "Stepup",
            "last_name": "User",
            "display_name": "Stepup User",
            "phone": "+254700000002",
        },
    )
    assert registration.status_code == 201
    unverified_login = client.post(
        "/auth/login",
        json={"email": email, "password": TEST_PASSWORD, "tenant_id": tenant_id},
    )
    assert unverified_login.status_code == 403
    assert unverified_login.get_json()["error"] == "email_verification_required"
    verify_response = client.post(
        "/auth/verify-email",
        json={
            "email": email,
            "token": registration.get_json()["verification_token"],
            "tenant_id": tenant_id,
        },
    )
    assert verify_response.status_code == 200
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(username=username, tenant_id=tenant_id).one()
        attrs = dict(account.attributes or {})
        attrs["onboarding_completed"] = True
        account.attributes = attrs
        session.commit()

    delivered_codes = []

    def capture_login_code(**kwargs):
        delivered_codes.append(kwargs["code"])
        return SimpleNamespace(ok=True)

    monkeypatch.setattr(advanced_features, "send_login_security_otp_email", capture_login_code)
    challenge = client.post(
        "/auth/session-step-up",
        json={
            "identifier": username,
            "tenant_id": tenant_id,
            "next": "/transactions?q=failed",
        },
    )
    assert challenge.status_code == 202
    assert challenge.get_json()["masked_email"] is None
    assert delivered_codes == []

    login_response = client.post(
        "/auth/login",
        json={"username": email, "password": TEST_PASSWORD, "tenant_id": tenant_id, "device_id": "device-verify"},
    )
    assert login_response.status_code == 200, login_response.get_data(as_text=True)
    body = login_response.get_json()
    assert body["access_token"]
    assert "refresh_token" not in body
    assert client.get_cookie("pesaguard_refresh_token") is not None
    assert client.get_cookie("pesaguard_session") is not None
    assert body["expires_in"] <= 15 * 60
    assert body["email_verified"] is True
    assert body["onboarding_completed"] is True

    with SessionLocal() as session:
        session_record = session.query(UserSession).filter_by(user_id=body["user"]["id"], tenant_id=tenant_id).first()
        assert session_record is not None
        identity = session.query(UserIdentity).filter_by(user_id=body["user"]["id"], tenant_id=tenant_id).one()
        assert identity.last_login_at is not None
        assert identity.last_activity_at is not None

    _clean_user_email(email, tenant_id)


def test_session_step_up_attempt_limit_sends_security_alert(client, monkeypatch):
    email = f"stepup-lockout-{uuid.uuid4().hex}@example.com"
    username = f"stepup-lockout-{uuid.uuid4().hex[:12]}"
    tenant_id = "stepup-lockout-tenant"
    registration = client.post(
        "/auth/register",
        json={
            "username": username,
            "email": email,
            "password": TEST_PASSWORD,
            "tenant_id": tenant_id,
        },
    )
    assert registration.status_code == 201
    alerts = []
    monkeypatch.setattr(
        advanced_features,
        "send_excess_otp_attempts_email",
        lambda **kwargs: alerts.append(kwargs) or SimpleNamespace(ok=True),
    )
    wrong_code = "000000" if registration.get_json()["verification_token"] != "000000" else "111111"

    responses = [
        client.post(
            "/auth/session-step-up/verify",
            json={"identifier": username, "tenant_id": tenant_id, "code": wrong_code},
        )
        for _ in range(5)
    ]

    assert [response.status_code for response in responses] == [400, 400, 400, 400, 423]
    assert len(alerts) == 1
    assert alerts[0]["to"] == email
    assert alerts[0]["purpose"] == "email verification"
    _clean_user_email(email, tenant_id)


def test_authenticated_api_routes_require_verified_email(client, monkeypatch):
    principal = User(
        user_id="pending-user",
        username="pending-user",
        tenant_id="test-tenant",
        roles=["operator"],
        permissions=[],
        email_verified=False,
        onboarding_completed=False,
    )
    monkeypatch.setattr(
        AuthRBAC,
        "verify_token",
        classmethod(lambda _cls, _token: principal),
    )

    response = client.get("/auth/verify", headers={"Authorization": "Bearer pending-token"})

    assert response.status_code == 403
    assert response.get_json()["code"] == "EMAIL_VERIFICATION_REQUIRED"
    assert response.get_json()["next"] == "/verify-email"


def test_refresh_rotation_and_reuse_revoke_the_entire_family(client):
    email = f"refresh-user-{uuid.uuid4().hex}@example.com"
    tenant_id = "refresh-tenant"
    registration = client.post(
        "/auth/register",
        json={"username": "refresh-user", "email": email, "password": TEST_PASSWORD, "tenant_id": tenant_id},
    )
    assert registration.status_code == 201
    assert client.post(
        "/auth/verify-email",
        json={"email": email, "token": registration.get_json()["verification_token"], "tenant_id": tenant_id},
    ).status_code == 200
    login = client.post(
        "/auth/login",
        json={
            "username": email,
            "password": TEST_PASSWORD,
            "tenant_id": tenant_id,
            "device_id": "refresh-device",
        },
    )
    assert login.status_code == 200
    original = client.get_cookie("pesaguard_refresh_token").value

    rotation = AuthRBAC.rotate_refresh_token(original, device_id="refresh-device")
    assert rotation is not None
    _, replacement = rotation
    assert AuthRBAC.verify_refresh_token(original) is None
    assert AuthRBAC.verify_refresh_token(replacement) is not None

    with SessionLocal() as session:
        original_record = session.query(RefreshTokenRecord).filter_by(
            token_hash=AuthRBAC._hash_refresh_token(original),
        ).one()
        refresh_context = {
            "user_agent": original_record.user_agent,
            "ip_address": original_record.ip_address,
        }

    with pytest.raises(RefreshTokenRotationInProgress):
        AuthRBAC.rotate_refresh_token(
            original,
            device_id="refresh-device",
            **refresh_context,
        )
    assert AuthRBAC.verify_refresh_token(replacement) is not None

    with SessionLocal() as session:
        record = session.query(RefreshTokenRecord).filter_by(
            token_hash=AuthRBAC._hash_refresh_token(original),
        ).one()
        record.used_at = datetime.now(UTC) - timedelta(seconds=30)
        session.commit()

    assert AuthRBAC.rotate_refresh_token(
        original,
        device_id="refresh-device",
        **refresh_context,
    ) is None
    assert AuthRBAC.verify_refresh_token(replacement) is None

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        session.query(RefreshTokenRecord).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(UserSession).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(PasswordResetState).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(PasswordHistory).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(PasswordCredential).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(UserIdentity).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
        session.delete(account)
        session.commit()


def test_password_reset_and_lockout(client, monkeypatch):
    email = "resetuser@example.com"
    tenant_id = "test-tenant"
    _clean_user_email(email, tenant_id)
    registration = client.post(
        "/auth/register",
        json={"username": "resetuser", "email": email, "password": "OriginalPass123!", "tenant_id": tenant_id},
    ).get_json()
    assert client.post(
        "/auth/verify-email",
        json={"email": email, "token": registration["verification_token"], "tenant_id": tenant_id},
    ).status_code == 200

    import rate_limiter

    clock = [datetime.now(UTC)]
    # Advance the same synthetic clock for login throttling and credential lockout.
    monkeypatch.setattr(rate_limiter, "time", SimpleNamespace(time=lambda: clock[0].timestamp()))
    monkeypatch.setattr(advanced_features, "_now_utc", lambda: clock[0])
    failed_attempts = 0
    while failed_attempts < 5:
        response = client.post(
            "/auth/login",
            json={"username": email, "password": "WrongPass123!", "tenant_id": tenant_id},
        )
        assert response.status_code in {401, 423, 429}
        if response.status_code == 423:
            break
        if response.status_code == 429:
            clock[0] += timedelta(seconds=int(response.get_json()["retry_after"]) + 1)
            continue
        failed_attempts += 1
        clock[0] += timedelta(seconds=int(response.headers.get("Retry-After", "1")))
    assert response.status_code == 423
    # Let the per-minute request bucket refill without lifting the account lock.
    clock[0] += timedelta(seconds=61)
    assert client.post(
        "/auth/login",
        json={"username": email, "password": "OriginalPass123!", "tenant_id": tenant_id},
    ).status_code == 423

    reset_request = client.post("/auth/password-reset/request", json={"email": email, "tenant_id": tenant_id})
    reset_confirm = client.post(
        "/auth/password-reset/confirm",
        json={"email": email, "token": reset_request.get_json()["reset_token"], "new_password": "NewPass45678!", "tenant_id": tenant_id},
    )
    assert reset_confirm.status_code == 200
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        assert account.status == "active"
        assert account.attributes["failed_login_count"] == 0
        assert "locked_until" not in account.attributes
    clock[0] += timedelta(seconds=61)
    assert client.post(
        "/auth/login",
        json={"username": email, "password": "NewPass45678!", "tenant_id": tenant_id},
    ).status_code == 200
    _clean_user_email(email, tenant_id)


def test_expired_password_and_reset_revoke_existing_session(client):
    email = "expireduser@example.com"
    tenant_id = "test-tenant"
    _clean_user_email(email, tenant_id)
    registration = client.post(
        "/auth/register",
        json={"username": "expireduser", "email": email, "password": "OriginalPass123!", "tenant_id": tenant_id},
    ).get_json()
    assert client.post(
        "/auth/verify-email",
        json={"email": email, "token": registration["verification_token"], "tenant_id": tenant_id},
    ).status_code == 200
    login = client.post(
        "/auth/login",
        json={"username": email, "password": "OriginalPass123!", "tenant_id": tenant_id, "device_id": "reset-device"},
    )
    assert login.status_code == 200
    old_token = login.get_json()["access_token"]
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        credential = session.query(PasswordCredential).filter_by(user_id=account.id, tenant_id=tenant_id, status="ACTIVE").one()
        credential.expires_at = datetime.now(UTC) - timedelta(minutes=1)
        session.commit()
    expired = client.post("/auth/login", json={"username": email, "password": "OriginalPass123!", "tenant_id": tenant_id})
    assert expired.status_code == 403
    assert expired.get_json()["error"] == "password_expired"
    reset_request = client.post("/auth/password-reset/request", json={"email": email, "tenant_id": tenant_id})
    reset_confirm = client.post(
        "/auth/password-reset/confirm",
        json={"email": email, "token": reset_request.get_json()["reset_token"], "new_password": "NewPass45678!", "tenant_id": tenant_id},
    )
    assert reset_confirm.status_code == 200
    assert client.get("/auth/verify", headers={"Authorization": f"Bearer {old_token}"}).status_code == 401
    _clean_user_email(email, tenant_id)


def test_totp_recovery_email_and_reset_workflow(client, monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    monkeypatch.setenv("PESAGUARD_ENV", "development")
    email = f"mfauser-{uuid.uuid4().hex}@example.com"
    tenant_id = "test-tenant"
    _clean_user_email(email, tenant_id)

    registration_response = client.post(
        "/auth/register",
        json={"username": "mfauser", "email": email, "password": "OriginalPass123!", "tenant_id": tenant_id},
    )
    registration = registration_response.get_json()
    if "verification_token" not in registration:
        registration = client.post(
            "/auth/verify-email/resend",
            json={"email": email, "tenant_id": tenant_id},
        ).get_json()
    assert client.post(
        "/auth/verify-email",
        json={"email": email, "token": registration["verification_token"], "tenant_id": tenant_id},
    ).status_code == 200

    login = client.post(
        "/auth/login",
        json={"username": email, "password": "OriginalPass123!", "tenant_id": tenant_id},
    )
    token = login.get_json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    enrollment = client.post("/auth/mfa/enroll", headers=headers, json={})
    assert enrollment.status_code == 201, enrollment.get_data(as_text=True)
    enrollment_body = enrollment.get_json()
    secret = enrollment_body["secret"]
    recovery_code = enrollment_body["recovery_codes"][0]

    enabled = client.post(
        "/auth/mfa/enroll/verify",
        headers=headers,
        json={"code": _totp_code(secret)},
    )
    assert enabled.status_code == 200, enabled.get_data(as_text=True)

    missing_mfa = client.post(
        "/auth/login",
        json={"username": email, "password": "OriginalPass123!", "tenant_id": tenant_id},
    )
    assert missing_mfa.status_code == 401
    assert missing_mfa.get_json()["error"] == "mfa_required"
    assert "login_challenge_id" not in missing_mfa.get_json()

    recovery_login = client.post(
        "/auth/login",
        json={"username": email, "password": "OriginalPass123!", "tenant_id": tenant_id, "recovery_code": recovery_code},
    )
    assert recovery_login.status_code == 200, recovery_login.get_data(as_text=True)
    headers = {"Authorization": f"Bearer {recovery_login.get_json()['access_token']}"}

    reused_recovery = client.post(
        "/auth/login",
        json={"username": email, "password": "OriginalPass123!", "tenant_id": tenant_id, "recovery_code": recovery_code},
    )
    assert reused_recovery.status_code == 401

    from pesaguard_backend_pipeline.communications import mailer
    from models import MFAChallenge, MFAFactor, MFARecovery

    sent = []

    def capture(**payload):
        sent.append(payload)
        return mailer.MailResult(ok=True)

    # Exercise real rendering/expiry with no transport and no returned test code.
    with monkeypatch.context() as local:
        local.setattr(mailer, "_send", capture)
        local.setattr(advanced_features, "send_login_security_otp_email", mailer.send_login_security_otp_email)
        local.setattr(advanced_features, "_is_production_environment", lambda: True)
        email_challenge = client.post("/auth/mfa/email/request", headers=headers, json={})
    assert email_challenge.status_code == 201, email_challenge.get_data(as_text=True)
    email_body = email_challenge.get_json()
    assert "verification_code" not in email_body
    assert sent[-1]["subject"] == "Verify your PesaGuard MFA email"
    assert email_body["expires_in"] == 600
    with SessionLocal() as session:
        email_record = session.get(MFAChallenge, email_body["challenge_id"])
        expected_expiry = email_record.expires_at.strftime("%d %b %Y, %H:%M:%S UTC")
    assert email_body["challenge_id"] in sent[-1]["idempotency_key"]
    assert expected_expiry in sent[-1]["text"] and expected_expiry in sent[-1]["markup"]
    email_verified = client.post(
        "/auth/mfa/email/verify",
        headers=headers,
        json={"challenge_id": email_body["challenge_id"], "code": re.search(r"\b\d{6}\b", sent[-1]["text"]).group()},
    )
    assert email_verified.status_code == 200
    assert email_verified.get_json()["verified"] is True

    reset_without_factor = client.post("/auth/mfa/reset/request", headers=headers, json={})
    assert reset_without_factor.status_code == 401
    assert len(sent) == 1

    with monkeypatch.context() as local:
        local.setattr(mailer, "_send", capture)
        local.setattr(advanced_features, "send_login_security_otp_email", mailer.send_login_security_otp_email)
        local.setattr(advanced_features, "_allow_test_verification_tokens", lambda: False)
        actual_policy = advanced_features._mfa_policy_for_tenant
        local.setattr(advanced_features, "_mfa_policy_for_tenant", lambda tenant: {**actual_policy(tenant), "challenge_ttl_seconds": 367})
        reset_request = client.post(
            "/auth/mfa/reset/request", headers=headers,
            json={"recovery_code": enrollment_body["recovery_codes"][1]},
        )
    assert reset_request.status_code == 201, reset_request.get_data(as_text=True)
    reset_body = reset_request.get_json()
    assert "verification_code" not in reset_body
    assert sent[-1]["subject"] == "Confirm your PesaGuard MFA reset"
    assert reset_body["expires_in"] == 367
    with SessionLocal() as session:
        reset_record = session.get(MFAChallenge, reset_body["challenge_id"])
        expected_expiry = reset_record.expires_at.strftime("%d %b %Y, %H:%M:%S UTC")
    assert reset_body["challenge_id"] in sent[-1]["idempotency_key"]
    assert expected_expiry in sent[-1]["text"] and expected_expiry in sent[-1]["markup"]
    confirmation = {"challenge_id": reset_body["challenge_id"], "code": re.search(r"\b\d{6}\b", sent[-1]["text"]).group()}

    with SessionLocal() as session:
        affected_account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        account_id = affected_account.id
        authorization_version = affected_account.authorization_version
        assert session.query(MFAFactor).filter_by(user_id=account_id, status="active").count() == 1
        assert session.query(MFARecovery).filter_by(user_id=account_id, used_at=None).count() >= 1

    reset_confirm = client.post("/auth/mfa/reset/confirm", headers=headers, json=confirmation)
    assert reset_confirm.status_code == 200, reset_confirm.get_data(as_text=True)
    assert reset_confirm.get_json()["sign_in_required"] is True
    assert client.get("/auth/verify", headers=headers).status_code == 401
    with SessionLocal() as session:
        affected_account = session.get(UserAccount, account_id)
        assert affected_account.mfa_enabled is False
        assert affected_account.authorization_version == authorization_version + 1
        factors = session.query(MFAFactor).filter_by(tenant_id=tenant_id, user_id=account_id).all()
        assert factors and all(factor.status == "revoked" and factor.secret_encrypted is None for factor in factors)
        assert not session.query(MFARecovery).filter_by(tenant_id=tenant_id, user_id=account_id).count()
        assert not session.query(UserSession).filter_by(tenant_id=tenant_id, user_id=account_id, active=True).count()

    after_reset = client.post(
        "/auth/login",
        json={"username": email, "password": "OriginalPass123!", "tenant_id": tenant_id},
    )
    assert after_reset.status_code == 200

    _clean_user_email(email, tenant_id)


def test_onboarding_invitation_acceptance_attaches_the_owner_and_stays_tenant_scoped(client, monkeypatch):
    import json

    from pesaguard_backend_pipeline.data_protection import encrypt_value

    email = f"onboarding-invite-{uuid.uuid4().hex}@example.com"
    tenant_id = f"onboarding-invite-{uuid.uuid4().hex[:8]}"
    username = f"onboarding-invite-{uuid.uuid4().hex[:12]}"
    registration = client.post(
        "/auth/register",
        json={
            "username": username,
            "email": email,
            "password": TEST_PASSWORD,
            "tenant_id": tenant_id,
            "first_name": "Invited",
            "last_name": "Administrator",
            "display_name": "Invited Administrator",
            "phone": "+254700000019",
        },
    )
    assert registration.status_code == 201
    verified = client.post(
        "/auth/verify-email",
        json={
            "email": email,
            "token": registration.get_json()["verification_token"],
            "tenant_id": tenant_id,
        },
    )
    assert verified.status_code == 200
    login = client.post(
        "/auth/login",
        json={"username": email, "password": TEST_PASSWORD, "tenant_id": tenant_id},
    )
    assert login.status_code == 200
    headers = {"Authorization": f"Bearer {login.get_json()['access_token']}"}
    user_id = login.get_json()["user"]["id"]
    token = f"onboarding-invitation-{uuid.uuid4().hex}{uuid.uuid4().hex}"
    organization_id = f"org-onboarding-{uuid.uuid4().hex[:12]}"
    invitation_id = f"invite-onboarding-{uuid.uuid4().hex[:12]}"
    case_id = f"assist-onboarding-{uuid.uuid4().hex[:12]}"
    with SessionLocal() as session:
        session.add(Organization(
            id=organization_id,
            tenant_id=tenant_id,
            name="Invited Organization",
            slug=f"invited-{uuid.uuid4().hex[:8]}",
            owner_user_id=None,
            onboarding_method="ASSISTED",
            status="draft",
            settings={"activation": {"status": "DRAFT"}},
        ))
        session.add(AssistedOnboardingCase(
            id=case_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            invitation_id=invitation_id,
            assigned_to_user_id="private-operations-actor",
            created_by_user_id="private-operations-actor",
            status="awaiting_administrator",
            encrypted_details=encrypt_value(json.dumps({
                "organization_name": "Invited Organization",
                "organization_type": "SACCO",
                "administrator_email": email,
                "notes": "private operations note",
            })),
            created_at=datetime.now(UTC),
            updated_at=datetime.now(UTC),
        ))
        session.add(UserAccount(
            id="private-operations-actor",
            tenant_id=tenant_id,
            username="Onboarding Specialist",
            roles=["operator"],
            status="active",
        ))
        session.add(AssistedOnboardingSession(
            id=f"assisted-session-{uuid.uuid4().hex[:12]}",
            tenant_id=tenant_id,
            case_id=case_id,
            representative_user_id="private-operations-actor",
            created_by_user_id="private-operations-actor",
            starts_at=datetime.now(UTC) + timedelta(days=2),
            ends_at=datetime.now(UTC) + timedelta(days=2, hours=1),
            time_zone="Africa/Nairobi",
            session_type="in_person",
            status="scheduled",
            encrypted_details=encrypt_value(json.dumps({
                "location_or_link": "PesaGuard office",
                "agenda": "Review the onboarding checklist.",
                "internal_notes": "Private staff preparation notes.",
            })),
            created_at=datetime.now(UTC),
            updated_at=datetime.now(UTC),
        ))
        session.add(OrganizationInvitation(
            id=invitation_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            email=email.strip().lower(),
            role="admin",
            invitation_type="onboarding_admin",
            assisted_case_id=case_id,
            token_digest=hashlib.sha256(token.encode("utf-8")).hexdigest(),
            status="pending",
            provider_status="accepted",
            invited_by_user_id="platform-operator",
            created_at=datetime.now(UTC),
            expires_at=datetime.now(UTC) + timedelta(days=1),
        ))
        session.commit()

    preview = client.get(f"/auth/onboarding/invitations/validate/{token}")
    assert preview.status_code == 200
    assert preview.get_json()["organization_name"] == "Invited Organization"
    assert preview.get_json()["method"] == "ASSISTED"

    accepted = client.post(
        "/auth/invitations/accept",
        headers=headers,
        json={"token": token},
    )
    assert accepted.status_code == 200, accepted.get_data(as_text=True)
    assert accepted.get_json()["organization_id"] == organization_id
    assert accepted.get_json()["role"] == "owner"
    consent = client.post(
        "/auth/onboarding/representative-document-assistance",
        headers=headers,
        json={"authorized": True},
    )
    assert consent.status_code == 200, consent.get_data(as_text=True)
    assert consent.get_json()["authorized"] is True
    monkeypatch.setenv("PESAGUARD_DOCUMENT_STORAGE", "database")
    operations_user = User(
        user_id="assisted-document-operator",
        username="assisted-document-operator",
        tenant_id=tenant_id,
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
    )
    with monkeypatch.context() as operations_auth:
        operations_auth.setattr(
            AuthRBAC,
            "verify_token",
            classmethod(lambda _cls, _token: operations_user),
        )
        operations_auth.setattr(
            AuthRBAC,
            "check_permission",
            classmethod(lambda _cls, principal, permission: permission in principal.permissions),
        )
        prepared_document = client.post(
            f"/auth/onboarding/admin/assisted-cases/{case_id}/documents",
            headers={"Authorization": "Bearer assisted-document-operations"},
            data={
                "document_type": "certificate_of_incorporation",
                "file": (
                    BytesIO(b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF"),
                    "incorporation.pdf",
                    "application/pdf",
                ),
            },
        )
        assert prepared_document.status_code == 201, prepared_document.get_data(as_text=True)
        prepared_document_id = prepared_document.get_json()["document"]["id"]
    onboarding = client.get("/auth/onboarding", headers=headers)
    assert onboarding.status_code == 200, onboarding.get_data(as_text=True)
    assert onboarding.get_json()["organization_id"] == organization_id
    prepared_documents = client.get("/auth/onboarding/verification-documents", headers=headers)
    assert prepared_documents.status_code == 200
    assert [item["id"] for item in prepared_documents.get_json()["documents"]] == [prepared_document_id]
    downloaded_prepared_document = client.get(
        f"/auth/onboarding/verification-documents/{prepared_document_id}/download",
        headers=headers,
    )
    assert downloaded_prepared_document.status_code == 200
    assert downloaded_prepared_document.data == b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF"
    assisted_case = client.get("/auth/onboarding/assisted-case", headers=headers)
    assert assisted_case.status_code == 200, assisted_case.get_data(as_text=True)
    assisted_case_body = assisted_case.get_json()["case"]
    assert assisted_case_body["details"]["organization_name"] == "Invited Organization"
    assert assisted_case_body["details"]["administrator_email"] == email
    assert assisted_case_body["assigned_representative"] == {"name": "Onboarding Specialist"}
    assert len(assisted_case_body["sessions"]) == 1
    assert assisted_case_body["sessions"][0]["agenda"] == "Review the onboarding checklist."
    assert assisted_case_body["sessions"][0]["location_or_link"] == "PesaGuard office"
    assert assisted_case_body["sessions"][0]["representative_name"] == "Onboarding Specialist"
    assert "private-operations-actor" not in assisted_case.get_data(as_text=True)
    assert "private staff preparation notes" not in assisted_case.get_data(as_text=True)
    assert "internal_notes" not in assisted_case_body["sessions"][0]
    assert "notes" not in assisted_case_body["details"]
    assert "private operations note" not in assisted_case.get_data(as_text=True)
    assert "private-operations-actor" not in assisted_case.get_data(as_text=True)
    assert "assigned_to_user_id" not in assisted_case_body
    assert "created_by_user_id" not in assisted_case_body

    with SessionLocal() as session:
        organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).one()
        membership = session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            user_id=user_id,
        ).first()
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).one()
        assert organization.owner_user_id == user_id
        assert membership is None
        assert account.attributes["organization_id"] == organization_id
        assert account.attributes["onboarding_method"] == "ASSISTED"
        assert account.attributes["invitation_id"] == invitation_id

    replay = client.post(
        "/auth/invitations/accept",
        headers=headers,
        json={"token": token},
    )
    assert replay.status_code == 410
    invalid_preview = client.get(
        f"/auth/onboarding/invitations/validate/{uuid.uuid4().hex * 2}",
    )
    assert invalid_preview.status_code == 404
    unauthorized_admin_access = client.get(
        "/auth/onboarding/admin/applications",
        headers=headers,
    )
    assert unauthorized_admin_access.status_code == 403

    foreign_tenant_id = f"foreign-onboarding-{uuid.uuid4().hex[:8]}"
    foreign_token = f"foreign-onboarding-invitation-{uuid.uuid4().hex}{uuid.uuid4().hex}"
    with SessionLocal() as session:
        foreign_organization_id = f"org-foreign-{uuid.uuid4().hex[:12]}"
        session.add(Organization(
            id=foreign_organization_id,
            tenant_id=foreign_tenant_id,
            name="Foreign Organization",
            slug=f"foreign-{uuid.uuid4().hex[:8]}",
            owner_user_id=None,
            onboarding_method="ASSISTED",
            status="draft",
            settings={},
        ))
        session.add(OrganizationInvitation(
            id=f"invite-foreign-{uuid.uuid4().hex[:12]}",
            tenant_id=foreign_tenant_id,
            organization_id=foreign_organization_id,
            email=email.strip().lower(),
            role="admin",
            invitation_type="onboarding_admin",
            token_digest=hashlib.sha256(foreign_token.encode("utf-8")).hexdigest(),
            status="pending",
            provider_status="accepted",
            invited_by_user_id="platform-operator",
            created_at=datetime.now(UTC),
            expires_at=datetime.now(UTC) + timedelta(days=1),
        ))
        session.commit()
    cross_tenant_acceptance = client.post(
        "/auth/invitations/accept",
        headers=headers,
        json={"token": foreign_token},
    )
    assert cross_tenant_acceptance.status_code == 404

    draft = client.post(
        "/auth/onboarding/progress",
        headers=headers,
        json={"current_step": "verification", "data": {"organization_name": "Invited Organization", "registration_number": "BR-68391"}},
    )
    assert draft.status_code == 200, draft.get_json()
    with monkeypatch.context() as policy:
        policy.setenv(
            "PESAGUARD_ONBOARDING_DOCUMENT_REQUIREMENTS",
            '{"DEFAULT":["certificate_of_incorporation"]}',
        )
        verification = client.post("/auth/onboarding/verification/submit", headers=headers)
        assert verification.status_code == 200, verification.get_json()
        assert verification.get_json()["status"] == "review_required"


def test_assisted_case_profile_edits_validate_sync_draft_org_and_audit_changes():
    import json

    from pesaguard_backend_pipeline.data_protection import decrypt_value, encrypt_value

    tenant_id = f"assisted-profile-{uuid.uuid4().hex[:8]}"
    organization_id = f"org-{uuid.uuid4().hex[:12]}"
    case_id = f"assist-{uuid.uuid4().hex[:12]}"
    with SessionLocal() as session:
        session.add(Organization(
            id=organization_id,
            tenant_id=tenant_id,
            name="Original Organization",
            slug=f"original-{uuid.uuid4().hex[:8]}",
            owner_user_id=None,
            onboarding_method="ASSISTED",
            status="draft",
            settings={},
        ))
        session.add(AssistedOnboardingCase(
            id=case_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            created_by_user_id="profile-operator",
            status="open",
            encrypted_details=encrypt_value(json.dumps({
                "organization_name": "Original Organization",
                "organization_type": "SACCO",
                "registration_number": "",
                "administrator_name": "Authorized Administrator",
                "administrator_email": "admin@example.co.ke",
                "notes": "",
            })),
            created_at=datetime.now(UTC),
            updated_at=datetime.now(UTC),
        ))
        session.add(Organization(
            id=f"org-duplicate-{uuid.uuid4().hex[:12]}",
            tenant_id=tenant_id,
            name="Existing Organization",
            slug="existing-organization",
            owner_user_id=None,
            onboarding_method="ASSISTED",
            status="draft",
            settings={},
        ))
        session.commit()

    operator = User(
        user_id="profile-operator",
        username="profile-operator",
        tenant_id=tenant_id,
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
    )
    update_case = onboarding_workflow_routes.update_assisted_onboarding_case.__wrapped__
    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{case_id}",
        method="PATCH",
        json={
            "details": {
                "organization_name": "Updated Cooperative",
                "registration_number": "REG 12345",
                "administrator_email": " NEWADMIN@EXAMPLE.CO.KE ",
            },
            "notes": "Reviewed source documents.",
        },
    ):
        g.user = operator
        response, status = update_case(case_id)
    assert status == 200
    assert response.get_json()["case"]["details"]["administrator_email"] == "newadmin@example.co.ke"

    with SessionLocal() as session:
        organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).one()
        case = session.query(AssistedOnboardingCase).filter_by(id=case_id, tenant_id=tenant_id).one()
        event = session.query(OnboardingTimelineEvent).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            event_type="assisted_case_updated",
        ).one()
        details = json.loads(decrypt_value(case.encrypted_details))
        assert organization.name == "Updated Cooperative"
        assert organization.slug == "updated-cooperative"
        assert organization.registration_number_digest == onboarding_workflow_routes._registration_digest("REG 12345")
        assert details["notes"] == "Reviewed source documents."
        assert event.actor_user_id == operator.user_id
        assert set(event.details["changed_fields"]) == {
            "administrator_email",
            "notes",
            "organization_name",
            "registration_number",
            "status",
        }
        assert "ADMIN@EXAMPLE.CO.KE" not in json.dumps(event.details)

    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{case_id}",
        method="PATCH",
        json={"details": {"private_override": "not permitted"}},
    ):
        g.user = operator
        response, status = update_case(case_id)
    assert status == 400
    assert response.get_json()["error"] == "invalid_case_details"

    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{case_id}",
        method="PATCH",
        json={"details": {"organization_name": "Existing Organization"}},
    ):
        g.user = operator
        response, status = update_case(case_id)
    assert status == 409
    assert response.get_json()["error"] == "organization_already_exists"

    with SessionLocal() as session:
        organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).one()
        assert organization.name == "Updated Cooperative"
        case = session.query(AssistedOnboardingCase).filter_by(
            id=case_id,
            tenant_id=tenant_id,
        ).one()
        token = secrets.token_urlsafe(32)
        invitation_id = f"invite-{uuid.uuid4().hex[:12]}"
        session.add(OrganizationInvitation(
            id=invitation_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            email="newadmin@example.co.ke",
            role="admin",
            invitation_type="onboarding_admin",
            assisted_case_id=case_id,
            token_digest=hashlib.sha256(token.encode("utf-8")).hexdigest(),
            status="pending",
            provider_status="accepted",
            invited_by_user_id=operator.user_id,
            created_at=datetime.now(UTC),
            expires_at=datetime.now(UTC) + timedelta(days=1),
        ))
        case.invitation_id = invitation_id
        session.commit()

    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{case_id}",
        method="PATCH",
        json={"details": {"organization_name": "Changed After Invitation"}},
    ):
        g.user = operator
        response, status = update_case(case_id)
    assert status == 409
    assert response.get_json()["error"] == "case_profile_locked_after_invitation"

    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{case_id}",
        method="PATCH",
        json={"status": "approved"},
    ):
        g.user = operator
        response, status = update_case(case_id)
    assert status == 400
    assert response.get_json()["error"] == "invalid_case_status"


def test_operations_can_list_resend_and_revoke_onboarding_invitations(monkeypatch):
    tenant_id = f"invitation-management-{uuid.uuid4().hex[:8]}"
    organization_id = f"org-{uuid.uuid4().hex[:12]}"
    invitation_id = f"invite-{uuid.uuid4().hex[:12]}"
    original_token = secrets.token_urlsafe(32)
    original_digest = hashlib.sha256(original_token.encode("utf-8")).hexdigest()
    with SessionLocal() as session:
        session.add(Organization(
            id=organization_id,
            tenant_id=tenant_id,
            name="Invitation Management Test",
            slug=f"invitation-management-{uuid.uuid4().hex[:8]}",
            owner_user_id=None,
            onboarding_method="ASSISTED",
            status="draft",
            settings={},
        ))
        session.add(OrganizationInvitation(
            id=invitation_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            email="admin@example.com",
            role="admin",
            invitation_type="onboarding_admin",
            token_digest=original_digest,
            status="pending",
            provider_status="unknown",
            invited_by_user_id="operations-user",
            created_at=datetime.now(UTC),
            expires_at=datetime.now(UTC) + timedelta(days=2),
        ))
        session.commit()

    administrator = User(
        user_id="invitation-management-operator",
        username="invitation-management-operator",
        tenant_id="platform-system",
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
    )
    with app.test_request_context(
        "/auth/onboarding/admin/invitations",
        method="GET",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = administrator
        response, status = onboarding_workflow_routes.list_onboarding_invitations()
    assert status == 200
    invitation_json = next(
        item for item in response.get_json()["items"] if item["id"] == invitation_id
    )
    assert invitation_json["organization_name"] == "Invitation Management Test"
    assert "token_digest" not in invitation_json

    sent_tokens = []
    sent_delivery_ids = []

    def accept_email(**kwargs):
        sent_tokens.append(kwargs["token"])
        sent_delivery_ids.append(kwargs["delivery_event_id"])
        return SimpleNamespace(ok=True, message_id="mock-email", error_code=None, error_reason=None)

    monkeypatch.setattr(onboarding_workflow_routes, "_invitation_email", accept_email)
    with app.test_request_context(
        f"/auth/onboarding/admin/invitations/{invitation_id}/resend",
        method="POST",
        headers={"Authorization": "Bearer test"},
        json={},
    ):
        g.user = administrator
        response, status = onboarding_workflow_routes.resend_onboarding_invitation(invitation_id)
    assert status == 200
    assert response.get_json()["email_provider_accepted"] is True
    assert response.get_json()["delivery_confirmed"] is False
    assert len(sent_tokens) == 1
    resent_digest = hashlib.sha256(sent_tokens[0].encode("utf-8")).hexdigest()
    assert sent_delivery_ids == [f"resend-{resent_digest[:24]}"]
    assert "token_digest" not in response.get_json()["invitation"]

    with app.test_request_context(
        f"/auth/onboarding/invitations/validate/{original_token}",
        method="GET",
    ):
        response, status = onboarding_workflow_routes.validate_onboarding_invitation(original_token)
    assert status == 404
    with app.test_request_context(
        f"/auth/onboarding/invitations/validate/{sent_tokens[0]}",
        method="GET",
    ):
        response, status = onboarding_workflow_routes.validate_onboarding_invitation(sent_tokens[0])
    assert status == 200

    with app.test_request_context(
        f"/auth/onboarding/admin/invitations/{invitation_id}/extend",
        method="POST",
        headers={"Authorization": "Bearer test"},
        json={"days": 14},
    ):
        g.user = administrator
        response, status = onboarding_workflow_routes.extend_onboarding_invitation(invitation_id)
    assert status == 200

    with SessionLocal() as session:
        invitation = session.query(OrganizationInvitation).filter_by(id=invitation_id).one()
        rotated_digest = invitation.token_digest
        assert rotated_digest != original_digest
        assert rotated_digest == hashlib.sha256(sent_tokens[0].encode("utf-8")).hexdigest()
        assert invitation.status == "pending"
        assert invitation.provider_status == "accepted"
        expires_at = invitation.expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=UTC)
        assert expires_at > datetime.now(UTC) + timedelta(days=6)

    with app.test_request_context(
        f"/auth/onboarding/admin/invitations/{invitation_id}/revoke",
        method="POST",
        headers={"Authorization": "Bearer test"},
        json={},
    ):
        g.user = administrator
        response, status = onboarding_workflow_routes.revoke_onboarding_invitation(invitation_id)
    assert status == 200
    assert response.get_json()["status"] == "revoked"

    with app.test_request_context(
        f"/auth/onboarding/invitations/validate/{sent_tokens[0]}",
        method="GET",
    ):
        response, status = onboarding_workflow_routes.validate_onboarding_invitation(sent_tokens[0])
    assert status == 404

    with SessionLocal() as session:
        invitation = session.query(OrganizationInvitation).filter_by(id=invitation_id).one()
        assert invitation.status == "revoked"
        assert invitation.revoked_at is not None
        session.delete(invitation)
        session.query(Organization).filter_by(id=organization_id, tenant_id=tenant_id).delete()
        session.commit()


def test_rejected_application_reapplication_appeal_and_tenant_lifecycle():
    tenant_id = f"lifecycle-{uuid.uuid4().hex[:10]}"
    user_id = f"user-{uuid.uuid4().hex[:10]}"
    organization_id = f"org-{uuid.uuid4().hex[:10]}"
    submission_id = f"submission-{uuid.uuid4().hex[:10]}"
    application_reference = f"PG-{uuid.uuid4().hex[:12].upper()}"
    now = datetime.now(UTC)

    with SessionLocal() as session:
        account = UserAccount(
            id=user_id,
            tenant_id=tenant_id,
            username="lifecycle-user",
            email="lifecycle@example.com",
            attributes={
                "email_verified": True,
                "onboarding_completed": True,
                "organization_id": organization_id,
            },
            roles=["owner"],
            permissions=[],
            status="active",
        )
        organization = Organization(
            id=organization_id,
            tenant_id=tenant_id,
            name="Lifecycle Organization",
            slug=f"lifecycle-{uuid.uuid4().hex[:8]}",
            owner_user_id=user_id,
            status="rejected",
        )
        membership = OrganizationMembership(
            id=f"member-{uuid.uuid4().hex[:10]}",
            tenant_id=tenant_id,
            user_id=user_id,
            organization_id=organization_id,
            role="owner",
            active=False,
        )
        submission = OnboardingSubmission(
            id=submission_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            requested_by_user_id=user_id,
            application_reference=application_reference,
            onboarding_method="SELF_SERVICE",
            application_status="REJECTED",
            current_step="review",
            organization_verification_status="SUBMITTED",
            provisioning_status="NOT_STARTED",
            integration_status="NOT_CONFIGURED",
            review_status="rejected",
            customer_status_explanation="Application rejected for verification review.",
            activation_workflow_id=f"approval-{uuid.uuid4().hex[:10]}",
            idempotency_key=f"idempotency-{uuid.uuid4().hex}",
            status="rejected",
            submitted_at=now,
            created_at=now,
            updated_at=now,
        )
        decision = OnboardingApplicationDecision(
            id=f"decision-{uuid.uuid4().hex[:10]}",
            tenant_id=tenant_id,
            organization_id=organization_id,
            submission_id=submission_id,
            decision="reject",
            category="incomplete_documentation",
            customer_reason="Please replace the missing verification documents.",
            internal_reason="Evidence package incomplete.",
            reviewer_id="reviewer-1",
            reapplication_allowed=True,
            appeal_allowed=True,
            appeal_deadline=now + timedelta(days=14),
            decided_at=now,
        )
        session.add_all([account, organization, membership, submission, decision])
        session.commit()

    applicant = User(
        user_id=user_id,
        username="lifecycle-user",
        tenant_id=tenant_id,
        roles=["owner"],
        permissions=[],
    )
    with app.test_request_context(
        "/auth/onboarding/access-resolution",
        method="GET",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = applicant
        response = onboarding_workflow_routes.resolve_onboarding_access()
        assert response[1] == 200 if isinstance(response, tuple) else True
        body = response[0].get_json() if isinstance(response, tuple) else response.get_json()
        assert body["destination"] == "membership_revoked"
        assert body["code"] == "MEMBERSHIP_REVOKED"

    with SessionLocal() as session:
        membership = session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            user_id=user_id,
        ).one()
        membership.active = True
        session.commit()

    with app.test_request_context(
        f"/auth/onboarding/applications/{application_reference}/reapply",
        method="POST",
        headers={"Authorization": "Bearer test"},
        json={},
    ):
        g.user = applicant
        response = onboarding_workflow_routes.reapply_for_onboarding(application_reference)
        if isinstance(response, tuple):
            reapply_response, reapply_status = response
        else:
            reapply_response, reapply_status = response, response.status_code
    assert reapply_status == 201
    new_reference = reapply_response.get_json()["application_reference"]

    with SessionLocal() as session:
        new_submission = session.query(OnboardingSubmission).filter_by(
            tenant_id=tenant_id,
            application_reference=new_reference,
        ).one()
        assert new_submission.application_status == "DRAFT"
        reapplication = session.query(OnboardingReapplication).filter_by(
            tenant_id=tenant_id,
            previous_submission_id=submission_id,
            new_submission_id=new_submission.id,
        ).one()
        assert reapplication.requested_by_user_id == user_id

    with app.test_request_context(
        f"/auth/onboarding/applications/{application_reference}/appeal",
        method="POST",
        headers={"Authorization": "Bearer test"},
        json={"explanation": "The missing document was already uploaded.", "evidence": ["replacement.pdf"]},
    ):
        g.user = applicant
        response = onboarding_workflow_routes.submit_application_appeal(application_reference)
        if isinstance(response, tuple):
            appeal_response, appeal_status = response
        else:
            appeal_response, appeal_status = response, response.status_code
    assert appeal_status == 201
    appeal_id = appeal_response.get_json()["appeal_id"]

    administrator = User(
        user_id="platform-admin",
        username="platform-admin",
        tenant_id="platform-system",
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
    )
    with app.test_request_context(
        f"/auth/onboarding/admin/appeals/{appeal_id}/review",
        method="POST",
        headers={"Authorization": "Bearer test"},
        json={"decision": "overturned", "reason": "Appeal evidence accepted."},
    ):
        g.user = administrator
        response = onboarding_workflow_routes.review_application_appeal(appeal_id)
        if isinstance(response, tuple):
            appeal_review, appeal_review_status = response
        else:
            appeal_review, appeal_review_status = response, response.status_code
    # A newer application must not be overwritten by overturning its predecessor.
    assert appeal_review_status == 409
    assert appeal_review.get_json()["error"] == "application_not_reviewable"

    with SessionLocal() as session:
        appeal = session.query(OnboardingAppeal).filter_by(id=appeal_id).one()
        assert appeal.status == "SUBMITTED"
        assert session.get(OnboardingSubmission, submission_id).application_status == "REJECTED"
        assert session.query(OnboardingSubmission).filter_by(
            tenant_id=tenant_id, application_reference=new_reference,
        ).one().application_status == "DRAFT"


def test_tenant_lifecycle_preserves_membership_state_and_blocks_suspended_access(monkeypatch):
    tenant_id = f"lifecycle-guard-{uuid.uuid4().hex[:10]}"
    owner_id = f"owner-{uuid.uuid4().hex[:10]}"
    organization_id = f"org-{uuid.uuid4().hex[:10]}"
    owner = User(
        user_id=owner_id,
        username="lifecycle-owner",
        tenant_id=tenant_id,
        roles=["owner"],
        permissions=["read:settings"],
        organization_id=organization_id,
        email_verified=True,
        onboarding_completed=True,
    )
    administrator = User(
        user_id="lifecycle-platform-admin",
        username="lifecycle-platform-admin",
        tenant_id="platform-system",
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
    )
    organization_slug = f"lifecycle-{uuid.uuid4().hex[:8]}"

    with SessionLocal() as session:
        session.add_all([
            UserAccount(
                id=owner_id,
                tenant_id=tenant_id,
                username="lifecycle-owner",
                email="owner@example.com",
                attributes={
                    "email_verified": True,
                    "onboarding_completed": True,
                    "organization_id": organization_id,
                },
                roles=["owner"],
                permissions=["read:settings"],
                status="active",
                authorization_version=1,
            ),
            Organization(
                id=organization_id,
                tenant_id=tenant_id,
                name="Lifecycle Guard Organization",
                slug=organization_slug,
                owner_user_id=owner_id,
                status="active",
            ),
            OrganizationMembership(
                id=f"membership-owner-{uuid.uuid4().hex[:8]}",
                tenant_id=tenant_id,
                user_id=owner_id,
                organization_id=organization_id,
                role="owner",
                active=True,
            ),
            OrganizationMembership(
                id=f"membership-revoked-{uuid.uuid4().hex[:8]}",
                tenant_id=tenant_id,
                user_id=f"revoked-{uuid.uuid4().hex[:8]}",
                organization_id=organization_id,
                role="member",
                active=False,
            ),
        ])
        seed_provisioned_application(session, tenant_id, organization_id, owner_id)
        session.commit()

    revoked_users = []
    monkeypatch.setattr(
    AuthRBAC,
    "verify_token",
    classmethod(lambda _cls, _token: administrator),
    )
    monkeypatch.setattr(
        AuthRBAC,
        "check_permission",
        classmethod(lambda _cls, user, permission: permission in user.permissions),
    )
    monkeypatch.setattr(
        AuthRBAC,
        "revoke_user_access",
        classmethod(
            lambda _cls, user_id, _tenant_id, reason="": revoked_users.append((user_id, reason))
        ),
    )

    suspended = app.test_client().post(
        f"/auth/onboarding/admin/organizations/{organization_id}/lifecycle",
        headers={"Authorization": "Bearer lifecycle-admin-token"},
        json={"action": "suspend", "reason": "Customer requested a temporary pause."},
    )
    assert suspended.status_code == 200
    assert suspended.get_json()["status"] == "suspended"
    assert revoked_users == [(owner_id, "tenant suspend")]

    with SessionLocal() as session:
        memberships = session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).order_by(OrganizationMembership.user_id.asc()).all()
        assert sorted(row.active for row in memberships) == [False, True]

    from flask import Flask, jsonify

    access_app = Flask("organization-lifecycle-access-test")

    @access_app.get("/protected")
    @require_auth("read:settings")
    def protected_workspace():
        return jsonify({"status": "available"}), 200

    monkeypatch.setattr(
        AuthRBAC,
        "verify_token",
        classmethod(lambda _cls, _token: owner),
    )
    with access_app.test_client() as access_client:
        denied = access_client.get(
            "/protected",
            headers={"Authorization": "Bearer owner-access-token"},
        )
    assert denied.status_code == 403
    assert denied.get_json()["code"] == "ORGANIZATION_ACCESS_RESTRICTED"

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(id=owner_id, tenant_id=tenant_id).one()
        account.attributes = {**account.attributes, "email_verified": False}
        session.commit()
    monkeypatch.setattr(
        AuthRBAC,
        "verify_token",
        classmethod(lambda _cls, _token: administrator),
    )
    reactivation_blocked = app.test_client().post(
        f"/auth/onboarding/admin/organizations/{organization_id}/lifecycle",
        headers={"Authorization": "Bearer lifecycle-admin-token"},
        json={"action": "reactivate", "reason": "Temporary issue resolved."},
    )
    assert reactivation_blocked.status_code == 409
    assert reactivation_blocked.get_json()["error"] == "reactivation_owner_not_ready"

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(id=owner_id, tenant_id=tenant_id).one()
        account.attributes = {**account.attributes, "email_verified": True}
        session.commit()
    reactivated = app.test_client().post(
        f"/auth/onboarding/admin/organizations/{organization_id}/lifecycle",
        headers={"Authorization": "Bearer lifecycle-admin-token"},
        json={"action": "reactivate", "reason": "Temporary issue resolved."},
    )
    assert reactivated.status_code == 200
    assert reactivated.get_json()["status"] == "active"

    with SessionLocal() as session:
        memberships = session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).order_by(OrganizationMembership.user_id.asc()).all()
        assert sorted(row.active for row in memberships) == [False, True]

    monkeypatch.setattr(
        AuthRBAC,
        "verify_token",
        classmethod(lambda _cls, _token: owner),
    )
    with access_app.test_client() as access_client:
        restored = access_client.get(
            "/protected",
            headers={"Authorization": "Bearer owner-access-token"},
        )
    assert restored.status_code == 200

    monkeypatch.setattr(
        AuthRBAC,
        "verify_token",
        classmethod(lambda _cls, _token: administrator),
    )
    suspended_again = app.test_client().post(
        f"/auth/onboarding/admin/organizations/{organization_id}/lifecycle",
        headers={"Authorization": "Bearer lifecycle-admin-token"},
        json={"action": "suspend", "reason": "Revalidation test."},
    )
    assert suspended_again.status_code == 200
    with SessionLocal() as session:
        submission = session.query(OnboardingSubmission).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).one()
        session.delete(submission)
        session.commit()
    reactivation_without_submission = app.test_client().post(
        f"/auth/onboarding/admin/organizations/{organization_id}/lifecycle",
        headers={"Authorization": "Bearer lifecycle-admin-token"},
        json={"action": "reactivate", "reason": "No approved application remains."},
    )
    assert reactivation_without_submission.status_code == 409
    assert reactivation_without_submission.get_json()["error"] == "reactivation_approval_not_ready"


def test_assisted_case_assignment_requires_active_staff_and_records_audit_and_notification():
    import json

    from pesaguard_backend_pipeline.data_protection import encrypt_value

    tenant_id = f"assisted-assignment-{uuid.uuid4().hex[:8]}"
    case_id = f"assist-{uuid.uuid4().hex[:12]}"
    representative_id = f"operations-{uuid.uuid4().hex[:12]}"
    replacement_id = f"operator-{uuid.uuid4().hex[:12]}"
    inactive_id = f"inactive-{uuid.uuid4().hex[:12]}"
    foreign_id = f"foreign-{uuid.uuid4().hex[:12]}"
    manager_id = f"manager-{uuid.uuid4().hex[:12]}"
    foreign_tenant_id = f"foreign-assignment-{uuid.uuid4().hex[:8]}"
    now = datetime.now(UTC)

    customer_operator_id = f"customer-operator-{uuid.uuid4().hex[:12]}"
    with SessionLocal() as session:
        session.add_all([
            UserAccount(
                id=representative_id,
                tenant_id=tenant_id,
                username="Operations Representative",
                roles=["operations"],
                status="active",
                attributes={"full_name": "Operations Representative"},
            ),
            UserAccount(
                id=inactive_id,
                tenant_id=tenant_id,
                username="Inactive Representative",
                roles=["operations"],
                status="inactive",
            ),
            UserAccount(
                id=replacement_id,
                tenant_id=tenant_id,
                username="Replacement Representative",
                roles=["operations"],
                status="active",
            ),
            UserAccount(
                id=foreign_id,
                tenant_id=foreign_tenant_id,
                username="Foreign Representative",
                roles=["operations"],
                status="active",
            ),
            UserAccount(id=customer_operator_id, tenant_id=tenant_id, username=customer_operator_id,
                        roles=["operator"], status="active"),
            AssistedOnboardingCase(
                id=case_id,
                tenant_id=tenant_id,
                created_by_user_id="request-manager",
                status="open",
                encrypted_details=encrypt_value(json.dumps({})),
                created_at=now,
                updated_at=now,
            ),
        ])
        session.commit()

    manager = User(
        user_id=manager_id,
        username="onboarding-manager",
        tenant_id=tenant_id,
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
    )
    update_case = onboarding_workflow_routes.update_assisted_onboarding_case.__wrapped__
    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{case_id}",
        method="PATCH",
        json={
            "assigned_to_user_id": representative_id,
            "assignment_reason": "Business requested a Kiswahili-speaking representative.",
        },
    ):
        g.user = manager
        response, status = update_case(case_id)
    assert status == 200
    assert response.get_json()["case"]["assigned_to_user_id"] == representative_id

    with SessionLocal() as session:
        audit = session.query(AuditEvent).filter_by(
            tenant_id=tenant_id,
            aggregate_type="assisted_onboarding_case",
            aggregate_id=case_id,
            event_type="assisted_case_assignment_changed",
        ).one()
        notification = session.query(OnboardingInAppNotification).filter_by(
            tenant_id=tenant_id,
            user_id=representative_id,
            notification_type="assisted_case_assignment",
        ).one()
        assert audit.actor == manager_id
        assert audit.details["assigned_to_user_id"] == representative_id
        assert audit.details["reason"] == "Business requested a Kiswahili-speaking representative."
        assert notification.idempotency_key.startswith(f"assisted-case-assignment:{case_id}:")

    list_representatives = onboarding_workflow_routes.list_assisted_onboarding_representatives.__wrapped__
    with app.test_request_context("/auth/onboarding/admin/assisted-representatives"):
        g.user = manager
        response, status = list_representatives()
    assert status == 200
    items = response.get_json()["items"]
    assert {item["user_id"] for item in items} == {representative_id, replacement_id}
    assert next(item for item in items if item["user_id"] == representative_id)["open_case_count"] == 1
    assert next(item for item in items if item["user_id"] == replacement_id)["open_case_count"] == 0

    for ineligible_id in (inactive_id, foreign_id, customer_operator_id):
        with app.test_request_context(
            f"/auth/onboarding/admin/assisted-cases/{case_id}",
            method="PATCH",
            json={"assigned_to_user_id": ineligible_id},
        ):
            g.user = manager
            response, status = update_case(case_id)
        assert status == 400
        assert response.get_json()["error"] == "ineligible_case_assignee"

    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{case_id}",
        method="PATCH",
        json={
            "assigned_to_user_id": replacement_id,
            "assignment_reason": "Original representative is unavailable.",
        },
    ):
        g.user = manager
        response, status = update_case(case_id)
    assert status == 200
    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{case_id}",
        method="PATCH",
        json={
            "assigned_to_user_id": None,
            "assignment_reason": "No eligible representative is currently available.",
        },
    ):
        g.user = manager
        response, status = update_case(case_id)
    assert status == 200
    assert response.get_json()["case"]["assigned_to_user_id"] is None

    assignment_history = onboarding_workflow_routes.get_assisted_onboarding_assignment_history.__wrapped__
    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{case_id}/assignment-history",
    ):
        g.user = manager
        response, status = assignment_history(case_id)
    assert status == 200
    history = response.get_json()["items"]
    assert len(history) == 3
    assert history[0]["actor_user_id"] == manager_id
    assert history[0]["previous_assignee_user_id"] is None
    assert history[0]["assigned_to_user_id"] == representative_id
    assert history[0]["action"] == "assigned"
    assert history[0]["reason"] == "Business requested a Kiswahili-speaking representative."
    assert datetime.fromisoformat(history[0]["created_at"]).tzinfo is not None
    assert history[1]["previous_assignee_user_id"] == representative_id
    assert history[1]["assigned_to_user_id"] == replacement_id
    assert history[1]["action"] == "reassigned"
    assert history[2]["previous_assignee_user_id"] == replacement_id
    assert history[2]["assigned_to_user_id"] is None
    assert history[2]["action"] == "unassigned"

    with SessionLocal() as session:
        session.query(OnboardingInAppNotification).filter_by(
            tenant_id=tenant_id,
        ).filter(
            OnboardingInAppNotification.user_id.in_([representative_id, replacement_id]),
        ).delete(synchronize_session=False)
        session.query(AuditEvent).filter_by(tenant_id=tenant_id, aggregate_id=case_id).delete(
            synchronize_session=False,
        )
        session.query(AssistedOnboardingCase).filter_by(id=case_id, tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.query(UserAccount).filter(
            UserAccount.tenant_id == tenant_id,
            UserAccount.id.in_([representative_id, replacement_id, inactive_id]),
        ).delete(synchronize_session=False)
        session.query(UserAccount).filter_by(
            id=foreign_id,
            tenant_id=foreign_tenant_id,
        ).delete(synchronize_session=False)
        session.commit()


def test_staff_console_capability_uses_the_authenticated_account(client):
    tenant_id = f"rep-console-{uuid.uuid4().hex[:10]}"
    customer_id = f"operator-{uuid.uuid4().hex[:10]}"
    staff_id = f"platform-{uuid.uuid4().hex[:10]}"
    with SessionLocal() as session:
        for user_id, role in ((customer_id, "operator"), (staff_id, "platform-admin")):
            session.add(UserAccount(
                id=user_id, username=user_id, email=f"{user_id}@example.test",
                tenant_id=tenant_id, status="active", roles=[role],
                attributes={"email_verified": True, "onboarding_completed": False},
            ))
        session.commit()
    try:
        for user_id, role, expected in (
            (customer_id, "operator", False), (staff_id, "platform-admin", True),
        ):
            token = AuthRBAC.generate_token(
                user_id=user_id, username=user_id, tenant_id=tenant_id, roles=[role],
                email_verified=True, onboarding_completed=False,
            )
            response = client.get(
                "/auth/onboarding/representative/assisted-cases?limit=1",
                headers={"Authorization": f"Bearer {token}"},
            )
            assert response.status_code == 200, response.get_data(as_text=True)
            assert response.get_json()["representative_workspace_access"] is expected
            assert response.get_json()["items"] == []
    finally:
        with SessionLocal() as session:
            session.query(UserAccount).filter_by(tenant_id=tenant_id).delete(synchronize_session=False)
            session.commit()


def test_assisted_representative_access_is_limited_to_current_assignments():
    import json

    from pesaguard_backend_pipeline.data_protection import encrypt_value

    tenant_id = f"assisted-rep-scope-{uuid.uuid4().hex[:8]}"
    foreign_tenant_id = f"assisted-rep-foreign-{uuid.uuid4().hex[:8]}"
    representative_id = f"rep-{uuid.uuid4().hex[:12]}"
    replacement_id = f"rep-next-{uuid.uuid4().hex[:12]}"
    manager_id = f"manager-{uuid.uuid4().hex[:12]}"
    assigned_case_id = f"assigned-{uuid.uuid4().hex[:12]}"
    unassigned_case_id = f"unassigned-{uuid.uuid4().hex[:12]}"
    foreign_case_id = f"foreign-{uuid.uuid4().hex[:12]}"
    now = datetime.now(UTC)
    with SessionLocal() as session:
        session.add_all([
            UserAccount(
                id=representative_id,
                tenant_id=tenant_id,
                username="Assigned representative",
                roles=["operator"],
                status="active",
            ),
            UserAccount(
                id=replacement_id,
                tenant_id=tenant_id,
                username="Replacement representative",
                roles=["operations"],
                status="active",
            ),
            AssistedOnboardingCase(
                id=assigned_case_id,
                tenant_id=tenant_id,
                assigned_to_user_id=representative_id,
                created_by_user_id=manager_id,
                status="in_progress",
                encrypted_details=encrypt_value(json.dumps({
                    "organization_name": "Assigned Organization",
                })),
                created_at=now,
                updated_at=now,
            ),
            AssistedOnboardingCase(
                id=unassigned_case_id,
                tenant_id=tenant_id,
                created_by_user_id=manager_id,
                status="open",
                encrypted_details=encrypt_value(json.dumps({
                    "organization_name": "Unassigned Organization",
                })),
                created_at=now,
                updated_at=now,
            ),
            AssistedOnboardingCase(
                id=foreign_case_id,
                tenant_id=foreign_tenant_id,
                assigned_to_user_id=representative_id,
                created_by_user_id=manager_id,
                status="in_progress",
                encrypted_details=encrypt_value(json.dumps({
                    "organization_name": "Foreign Organization",
                })),
                created_at=now,
                updated_at=now,
            ),
        ])
        session.commit()

    representative = User(
        user_id=representative_id,
        username="assigned-representative",
        tenant_id=tenant_id,
        roles=["operator"],
        permissions=[],
    )
    list_cases = onboarding_workflow_routes.list_assigned_assisted_onboarding_cases.__wrapped__
    with app.test_request_context("/auth/onboarding/representative/assisted-cases"):
        g.user = representative
        response, status = list_cases()
    assert status == 200
    result = response.get_json()
    assert result["representative_workspace_access"] is True
    assert result["total"] == 1
    assert {item["id"] for item in result["items"]} == {assigned_case_id}
    assert result["items"][0]["details"]["organization_name"] == "Assigned Organization"

    create_activity = onboarding_workflow_routes.create_assisted_case_activity.__wrapped__
    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{assigned_case_id}/activities",
        method="POST",
        json={
            "activity_type": "initial_contact",
            "contact_method": "phone",
            "outcome": "interested",
            "summary": "The business confirmed interest in assisted onboarding.",
        },
    ):
        g.user = representative
        response, status = create_activity(assigned_case_id)
    assert status == 201

    list_activities = onboarding_workflow_routes.list_assisted_case_activities.__wrapped__
    for denied_case_id in (unassigned_case_id, foreign_case_id):
        with app.test_request_context(
            f"/auth/onboarding/admin/assisted-cases/{denied_case_id}/activities",
        ):
            g.user = representative
            response, status = list_activities(denied_case_id)
        assert status == 404
        assert response.get_json()["error"] == "case_not_found"

    manager = User(
        user_id=manager_id,
        username="onboarding-manager",
        tenant_id=tenant_id,
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
    )
    update_case = onboarding_workflow_routes.update_assisted_onboarding_case.__wrapped__
    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{assigned_case_id}",
        method="PATCH",
        json={"assigned_to_user_id": replacement_id},
    ):
        g.user = manager
        response, status = update_case(assigned_case_id)
    assert status == 200

    with app.test_request_context("/auth/onboarding/representative/assisted-cases"):
        g.user = representative
        response, status = list_cases()
    assert status == 200
    assert response.get_json()["total"] == 0
    assert response.get_json()["representative_workspace_access"] is False

    with SessionLocal() as session:
        closed_assignment = session.get(AssistedOnboardingCase, unassigned_case_id)
        closed_assignment.assigned_to_user_id = representative_id
        closed_assignment.status = "closed"
        session.commit()
    with app.test_request_context("/auth/onboarding/representative/assisted-cases"):
        g.user = representative
        response, status = list_cases()
    assert status == 200
    assert response.get_json()["representative_workspace_access"] is False
    assert response.get_json()["items"] == []

    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{assigned_case_id}/activities",
    ):
        g.user = representative
        response, status = list_activities(assigned_case_id)
    assert status == 404

    with SessionLocal() as session:
        session.query(AuditEvent).filter_by(
            tenant_id=tenant_id,
            aggregate_id=assigned_case_id,
        ).delete(synchronize_session=False)
        session.query(AssistedOnboardingContactActivity).filter_by(
            tenant_id=tenant_id,
            case_id=assigned_case_id,
        ).delete(synchronize_session=False)
        session.query(AssistedOnboardingCase).filter(
            AssistedOnboardingCase.id.in_([assigned_case_id, unassigned_case_id]),
            AssistedOnboardingCase.tenant_id == tenant_id,
        ).delete(synchronize_session=False)
        session.query(AssistedOnboardingCase).filter_by(
            tenant_id=foreign_tenant_id,
            id=foreign_case_id,
        ).delete(synchronize_session=False)
        session.query(UserAccount).filter(
            UserAccount.tenant_id == tenant_id,
            UserAccount.id.in_([representative_id, replacement_id]),
        ).delete(synchronize_session=False)
        session.commit()


def test_assisted_review_separation_and_information_requests():
    tenant_id = f"assisted-review-separation-{uuid.uuid4().hex[:8]}"
    organization_id = f"org-{uuid.uuid4().hex[:12]}"
    case_id = f"assist-{uuid.uuid4().hex[:12]}"
    submission_id = f"submission-{uuid.uuid4().hex[:12]}"
    application_reference = f"PG-{uuid.uuid4().hex[:12].upper()}"
    representative_id = f"operator-{uuid.uuid4().hex[:12]}"
    manager_id = f"manager-{uuid.uuid4().hex[:8]}"
    now = datetime.now(UTC)
    with SessionLocal() as session:
        session.add(Organization(
            id=organization_id,
            tenant_id=tenant_id,
            name="Assisted Review Organization",
            slug=f"assisted-review-{uuid.uuid4().hex[:8]}",
            owner_user_id=None,
            onboarding_method="ASSISTED",
            status="draft",
            settings={},
        ))
        session.add(AssistedOnboardingCase(
            id=case_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            assigned_to_user_id=representative_id,
            created_by_user_id=manager_id,
            status="submitted",
            encrypted_details="encrypted-assisted-case",
            created_at=now,
            updated_at=now,
        ))
        session.add(OnboardingSubmission(
            id=submission_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            requested_by_user_id=f"applicant-{uuid.uuid4().hex[:8]}",
            application_reference=application_reference,
            onboarding_method="ASSISTED",
            application_status="SUBMITTED",
            current_step="review",
            organization_verification_status="SUBMITTED",
            provisioning_status="NOT_STARTED",
            integration_status="NOT_CONFIGURED",
            review_status="submitted",
            assisted_case_id=case_id,
            activation_workflow_id=f"approval-{uuid.uuid4().hex[:12]}",
            idempotency_key=f"idempotency-{uuid.uuid4().hex}",
            status="submitted",
            submitted_at=now,
            created_at=now,
            updated_at=now,
        ))
        session.commit()


    separation_context = (
        tenant_id,
        organization_id,
        case_id,
        submission_id,
        application_reference,
        representative_id,
        manager_id,
        now,
    )
    tenant_id = f"assisted-info-request-{uuid.uuid4().hex[:8]}"
    organization_id = f"org-{uuid.uuid4().hex[:12]}"
    case_id = f"assist-{uuid.uuid4().hex[:12]}"
    submission_id = f"submission-{uuid.uuid4().hex[:12]}"
    workflow_id = f"approval-{uuid.uuid4().hex[:12]}"
    application_reference = f"PG-{uuid.uuid4().hex[:12].upper()}"
    applicant_id = f"applicant-{uuid.uuid4().hex[:12]}"
    reviewer_id = f"reviewer-{uuid.uuid4().hex[:12]}"
    representative_id = f"operator-{uuid.uuid4().hex[:12]}"
    unassigned_representative_id = f"operator-{uuid.uuid4().hex[:12]}"
    foreign_user_id = f"foreign-{uuid.uuid4().hex[:12]}"
    now = datetime.now(UTC)
    with SessionLocal() as session:
        session.add(Organization(
            id=organization_id,
            tenant_id=tenant_id,
            name="Information Request Organization",
            slug=f"info-request-{uuid.uuid4().hex[:8]}",
            owner_user_id=applicant_id,
            onboarding_method="ASSISTED",
            status="draft",
            settings={},
        ))
        session.add(UserAccount(
            id=applicant_id,
            tenant_id=tenant_id,
            username=applicant_id,
            email=f"{applicant_id}@example.com",
            attributes={"organization_id": organization_id},
        ))
        session.add(UserAccount(
            id=foreign_user_id,
            tenant_id=f"foreign-tenant-{uuid.uuid4().hex[:8]}",
            username=foreign_user_id,
            email=f"{foreign_user_id}@example.com",
            attributes={},
        ))
        session.add_all([
            UserAccount(
                id=representative_id,
                tenant_id=tenant_id,
                username=representative_id,
                status="active",
                roles=["operator"],
                attributes={},
            ),
            UserAccount(
                id=unassigned_representative_id,
                tenant_id=tenant_id,
                username=unassigned_representative_id,
                status="active",
                roles=["operator"],
                attributes={},
            ),
        ])
        session.add(AssistedOnboardingCase(
            id=case_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            assigned_to_user_id=representative_id,
            created_by_user_id=f"operations-{uuid.uuid4().hex[:8]}",
            status="submitted",
            encrypted_details="encrypted-assisted-case",
            created_at=now,
            updated_at=now,
        ))
        session.add(OrganizationApproval(
            id=workflow_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            request_type="onboarding_submission",
            requested_by=applicant_id,
            status="pending",
            reason="Awaiting application review.",
            approval_metadata={},
            created_at=now,
        ))
        session.add(OnboardingSubmission(
            id=submission_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            requested_by_user_id=applicant_id,
            application_reference=application_reference,
            onboarding_method="ASSISTED",
            application_status="SUBMITTED",
            current_step="review",
            organization_verification_status="SUBMITTED",
            provisioning_status="NOT_STARTED",
            integration_status="NOT_CONFIGURED",
            review_status="submitted",
            assisted_case_id=case_id,
            activation_workflow_id=workflow_id,
            idempotency_key=f"idempotency-{uuid.uuid4().hex}",
            status="submitted",
            submitted_at=now,
            created_at=now,
            updated_at=now,
        ))
        session.commit()

    reviewer = User(
        user_id=reviewer_id,
        username=reviewer_id,
        tenant_id="platform-system",
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
    )
    review_payload = {
        "decision": "request_information",
        "reason": "Please review the requested item and respond.",
        "information_requests": [{
            "section": "ownership_contacts",
            "requested_information": "Confirm the authorized signatory.",
            "responsible_party": "applicant",
            "due_at": (now + timedelta(days=2)).isoformat(),
        }, {
            "section": "security_access",
            "requested_information": "Confirm the assigned representative.",
            "responsible_party": "representative",
            "due_at": (now + timedelta(days=2)).isoformat(),
        }],
    }
    with app.test_request_context(
        f"/auth/onboarding/admin/applications/{application_reference}/review",
        method="POST",
        json={"decision": "request_information", "reason": "Please provide a correction."},
    ):
        g.user = reviewer
        missing_requests, missing_requests_status = (
            onboarding_workflow_routes.review_onboarding_application.__wrapped__(
                application_reference,
            )
        )
    assert missing_requests_status == 400
    assert missing_requests.get_json()["error"] == "information_requests_required"
    with app.test_request_context(
        f"/auth/onboarding/admin/applications/{application_reference}/review",
        method="POST",
        json={
            **review_payload,
            "information_requests": [{
                "section": "unknown",
                "requested_information": "Invalid section.",
            }],
        },
    ):
        g.user = reviewer
        malformed_request, malformed_request_status = (
            onboarding_workflow_routes.review_onboarding_application.__wrapped__(
                application_reference,
            )
        )
    assert malformed_request_status == 400
    assert malformed_request.get_json()["error"] == "invalid_information_requests"

    with app.test_request_context(
        f"/auth/onboarding/admin/applications/{application_reference}/review",
        method="POST",
        json=review_payload,
    ):
        g.user = reviewer
        review_response, review_status = onboarding_workflow_routes.review_onboarding_application.__wrapped__(
            application_reference,
        )
    assert review_status == 200
    with SessionLocal() as session:
        information_requests = session.query(OnboardingInformationRequest).filter_by(
            tenant_id=tenant_id,
            submission_id=submission_id,
        ).all()
        applicant_request = next(item for item in information_requests if item.responsible_party == "applicant")
        representative_request = next(item for item in information_requests if item.responsible_party == "representative")
        information_request_id = applicant_request.id
        representative_request_id = representative_request.id
        assert applicant_request.status == "open"
        assert applicant_request.section == "ownership_contacts"
        assert "Confirm the authorized signatory." not in applicant_request.encrypted_request

    foreign = User(
        user_id=foreign_user_id,
        username=foreign_user_id,
        tenant_id=f"foreign-tenant-{uuid.uuid4().hex[:8]}",
        roles=["owner"],
        permissions=[],
    )
    with SessionLocal() as session:
        foreign_account = session.query(UserAccount).filter_by(
            id=foreign_user_id,
        ).one()
        foreign.tenant_id = foreign_account.tenant_id
    with app.test_request_context(
        f"/auth/onboarding/information-requests/{information_request_id}/response",
        method="POST",
        json={"response": "Cross-tenant access must be denied."},
    ):
        g.user = foreign
        foreign_response, foreign_response_status = (
            advanced_features.submit_onboarding_information_request_response.__wrapped__(
                information_request_id,
            )
        )
    assert foreign_response_status == 404
    assert foreign_response.get_json()["error"]["code"] == "information_request_not_found"

    applicant = User(
        user_id=applicant_id,
        username=applicant_id,
        tenant_id=tenant_id,
        roles=["owner"],
        permissions=[],
    )
    with app.test_request_context(
        f"/auth/onboarding/information-requests/{information_request_id}/response",
        method="POST",
        json={"response": "The signatory is listed in the uploaded resolution."},
    ):
        g.user = applicant
        response_payload, response_status = advanced_features.submit_onboarding_information_request_response.__wrapped__(
            information_request_id,
        )
    assert response_status == 200
    assert response_payload.get_json()["information_request"]["status"] == "responded"
    assert response_payload.get_json()["information_request"]["response"] == (
        "The signatory is listed in the uploaded resolution."
    )
    with SessionLocal() as session:
        information_request = session.query(OnboardingInformationRequest).filter_by(
            id=information_request_id,
            tenant_id=tenant_id,
        ).one()
        assert information_request.status == "responded"
        assert "The signatory is listed" not in information_request.encrypted_response

    unassigned_representative = User(
        user_id=unassigned_representative_id,
        username=unassigned_representative_id,
        tenant_id=tenant_id,
        roles=["operator"],
        permissions=[],
    )
    with app.test_request_context(
        f"/auth/onboarding/information-requests/{representative_request_id}/response",
        method="POST",
        json={"response": "An unassigned representative must be denied."},
    ):
        g.user = unassigned_representative
        unassigned_response, unassigned_status = (
            advanced_features.submit_onboarding_information_request_response.__wrapped__(
                representative_request_id,
            )
        )
    assert unassigned_status == 404
    assert unassigned_response.get_json()["error"]["code"] == "information_request_not_found"

    assigned_representative = User(
        user_id=representative_id,
        username=representative_id,
        tenant_id=tenant_id,
        roles=["operator"],
        permissions=[],
    )
    with app.test_request_context(
        f"/auth/onboarding/information-requests/{representative_request_id}/response",
        method="POST",
        json={"response": "The assigned representative provided the requested detail."},
    ):
        g.user = assigned_representative
        representative_response, representative_status = (
            advanced_features.submit_onboarding_information_request_response.__wrapped__(
                representative_request_id,
            )
        )
    assert representative_status == 200
    assert representative_response.get_json()["information_request"]["status"] == "responded"

    with app.test_request_context(
        f"/auth/onboarding/admin/information-requests/{information_request_id}/resolve",
        method="POST",
        json={"resolution": "resolved"},
    ):
        g.user = reviewer
        resolution, resolution_status = onboarding_workflow_routes.resolve_onboarding_information_request.__wrapped__(
            information_request_id,
        )
    assert resolution_status == 200
    assert resolution.get_json()["information_request"]["status"] == "resolved"

    with app.test_request_context(
        f"/auth/onboarding/information-requests/{information_request_id}/response",
        method="POST",
        json={"response": "A resolved request must not be changed."},
    ):
        g.user = applicant
        closed_response, closed_response_status = (
            advanced_features.submit_onboarding_information_request_response.__wrapped__(
                information_request_id,
            )
        )
    assert closed_response_status == 409
    assert closed_response.get_json()["error"]["code"] == "information_request_not_open"

    with app.test_request_context(
        f"/auth/onboarding/submission/{application_reference}",
        method="GET",
    ):
        g.user = applicant
        applicant_status, applicant_status_code = advanced_features.get_onboarding_submission.__wrapped__(
            application_reference,
        )
    assert applicant_status_code == 200
    assert applicant_status.get_json()["information_requests"][0]["status"] == "resolved"

    with SessionLocal() as session:
        assert session.query(OnboardingTimelineEvent).filter_by(
            tenant_id=tenant_id,
            submission_id=submission_id,
            event_type="application_request_information",
        ).count() == 1
        assert session.query(OnboardingTimelineEvent).filter_by(
            tenant_id=tenant_id,
            submission_id=submission_id,
            event_type="application_information_request_responded",
        ).count() == 2
        assert session.query(OnboardingTimelineEvent).filter_by(
            tenant_id=tenant_id,
            submission_id=submission_id,
            event_type="application_information_request_resolved",
        ).count() == 1
        session.query(OnboardingInformationRequest).filter_by(
            tenant_id=tenant_id,
            submission_id=submission_id,
        ).delete(synchronize_session=False)
        session.query(OnboardingTimelineEvent).filter_by(
            tenant_id=tenant_id,
            submission_id=submission_id,
        ).delete(synchronize_session=False)
        session.query(OnboardingApplicationDecision).filter_by(
            tenant_id=tenant_id,
            submission_id=submission_id,
        ).delete(synchronize_session=False)
        session.query(OnboardingInAppNotification).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).delete(synchronize_session=False)
        session.query(OnboardingSubmission).filter_by(
            tenant_id=tenant_id,
            id=submission_id,
        ).delete(synchronize_session=False)
        session.query(AssistedOnboardingCase).filter_by(
            tenant_id=tenant_id,
            id=case_id,
        ).delete(synchronize_session=False)
        session.query(OrganizationApproval).filter_by(
            tenant_id=tenant_id,
            id=workflow_id,
        ).delete(synchronize_session=False)
        session.query(UserAccount).filter_by(
            tenant_id=tenant_id,
            id=applicant_id,
        ).delete(synchronize_session=False)
        session.query(UserAccount).filter_by(
            id=foreign_user_id,
        ).delete(synchronize_session=False)
        session.query(Organization).filter_by(
            tenant_id=tenant_id,
            id=organization_id,
        ).delete(synchronize_session=False)
        session.commit()

    (
        tenant_id,
        organization_id,
        case_id,
        submission_id,
        application_reference,
        representative_id,
        manager_id,
        now,
    ) = separation_context

    with SessionLocal() as session:
        assisted_case = session.query(AssistedOnboardingCase).filter_by(
            tenant_id=tenant_id,
            id=case_id,
        ).one()
        onboarding_workflow_routes._record_assisted_assignment(
            session,
            case=assisted_case,
            actor_user_id=manager_id,
            previous_assignee=representative_id,
            assigned_user_id=None,
            reason="Representative became unavailable.",
            now=now + timedelta(minutes=1),
        )
        assisted_case.assigned_to_user_id = None
        session.commit()

    reviewer = User(
        user_id=representative_id,
        username="assigned-representative",
        tenant_id=tenant_id,
        roles=["operator", "platform-admin"],
        permissions=["manage:all_tenants"],
    )
    with app.test_request_context(
        f"/auth/onboarding/admin/applications/{application_reference}/review",
        method="POST",
        json={"decision": "approve", "reason": "Application reviewed."},
    ):
        g.user = reviewer
        response, status = onboarding_workflow_routes.review_onboarding_application.__wrapped__(
            application_reference,
        )
    assert status == 409
    assert response.get_json()["error"] == "reviewer_separation_of_duties"

    with SessionLocal() as session:
        submission = session.query(OnboardingSubmission).filter_by(
            tenant_id=tenant_id,
            id=submission_id,
        ).one()
        assert submission.application_status == "SUBMITTED"
        assert session.query(OnboardingApplicationDecision).filter_by(
            tenant_id=tenant_id,
            submission_id=submission_id,
        ).count() == 0
        assert session.query(AuditEvent).filter_by(
            tenant_id=tenant_id,
            aggregate_id=case_id,
            event_type="assisted_review_separation_blocked",
        ).count() == 1
        session.query(AuditEvent).filter_by(tenant_id=tenant_id, aggregate_id=case_id).delete(
            synchronize_session=False,
        )
        session.query(OnboardingTimelineEvent).filter_by(
            tenant_id=tenant_id,
            submission_id=submission_id,
        ).delete(synchronize_session=False)
        session.query(OnboardingSubmission).filter_by(tenant_id=tenant_id, id=submission_id).delete(
            synchronize_session=False,
        )
        session.query(AssistedOnboardingCase).filter_by(tenant_id=tenant_id, id=case_id).delete(
            synchronize_session=False,
        )
        session.query(Organization).filter_by(tenant_id=tenant_id, id=organization_id).delete(
            synchronize_session=False,
        )
        session.commit()


def test_assisted_contact_activity_and_follow_up_are_encrypted_and_auditable():
    import json

    from pesaguard_backend_pipeline.data_protection import decrypt_value, encrypt_value

    tenant_id = f"assisted-activity-{uuid.uuid4().hex[:8]}"
    case_id = f"assist-{uuid.uuid4().hex[:12]}"
    representative_id = f"operations-{uuid.uuid4().hex[:12]}"
    manager_id = f"manager-{uuid.uuid4().hex[:12]}"
    now = datetime.now(UTC)
    with SessionLocal() as session:
        session.add_all([
            UserAccount(
                id=representative_id,
                tenant_id=tenant_id,
                username="Operations Representative",
                roles=["operations"],
                status="active",
            ),
            AssistedOnboardingCase(
                id=case_id,
                tenant_id=tenant_id,
                assigned_to_user_id=representative_id,
                created_by_user_id=manager_id,
                status="in_progress",
                encrypted_details=encrypt_value(json.dumps({})),
                created_at=now,
                updated_at=now,
            ),
        ])
        session.commit()

    manager = User(
        user_id=manager_id,
        username="onboarding-manager",
        tenant_id=tenant_id,
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
    )
    follow_up_at = now + timedelta(days=1)
    create_activity = onboarding_workflow_routes.create_assisted_case_activity.__wrapped__
    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{case_id}/activities",
        method="POST",
        json={
            "activity_type": "initial_contact",
            "contact_method": "phone",
            "outcome": "callback_requested",
            "summary": "The business requested a call after their board meeting.",
            "next_action": "Call the business contact.",
            "follow_up_at": follow_up_at.isoformat(),
        },
    ):
        g.user = manager
        response, status = create_activity(case_id)
    assert status == 201
    activity_id = response.get_json()["activity"]["id"]
    task_id = response.get_json()["follow_up_task_id"]
    assert task_id

    list_activities = onboarding_workflow_routes.list_assisted_case_activities.__wrapped__
    with app.test_request_context(f"/auth/onboarding/admin/assisted-cases/{case_id}/activities"):
        g.user = manager
        response, status = list_activities(case_id)
    assert status == 200
    assert response.get_json()["items"][0]["summary"] == "The business requested a call after their board meeting."
    assert response.get_json()["items"][0]["follow_up_at"] is not None

    list_follow_ups = onboarding_workflow_routes.list_assisted_case_follow_ups.__wrapped__
    with app.test_request_context(f"/auth/onboarding/admin/assisted-cases/{case_id}/follow-ups"):
        g.user = manager
        response, status = list_follow_ups(case_id)
    assert status == 200
    assert response.get_json()["items"][0]["title"] == "Call the business contact."
    assert response.get_json()["items"][0]["source_activity_id"] == activity_id

    update_follow_up = onboarding_workflow_routes.update_assisted_case_follow_up.__wrapped__
    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{case_id}/follow-ups/{task_id}",
        method="PATCH",
        json={"status": "completed"},
    ):
        g.user = manager
        response, status = update_follow_up(case_id, task_id)
    assert status == 200
    assert response.get_json()["task"]["status"] == "completed"

    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{case_id}/activities",
        method="POST",
        json={
            "activity_type": "email",
            "contact_method": "email",
            "outcome": "contact_successful",
            "summary": "The business replied with requested information.",
            "occurred_at": "2026-11-23T12:00:00",
        },
    ):
        g.user = manager
        response, status = create_activity(case_id)
    assert status == 400
    assert response.get_json()["error"] == "invalid_case_activity_time"

    with SessionLocal() as session:
        activity = session.query(AssistedOnboardingContactActivity).filter_by(
            id=activity_id,
            tenant_id=tenant_id,
        ).one()
        task = session.query(AssistedOnboardingFollowUpTask).filter_by(
            id=task_id,
            tenant_id=tenant_id,
        ).one()
        notification = session.query(OnboardingInAppNotification).filter_by(
            tenant_id=tenant_id,
            user_id=representative_id,
            notification_type="assisted_follow_up_due",
        ).one()
        assert "business requested a call" not in activity.encrypted_details.lower()
        assert json.loads(decrypt_value(activity.encrypted_details))["summary"] == "The business requested a call after their board meeting."
        assert task.status == "completed"
        assert task.source_activity_id == activity_id
        assert notification.idempotency_key == f"assisted-follow-up:{task_id}"
        assert session.query(AuditEvent).filter_by(
            tenant_id=tenant_id,
            aggregate_id=case_id,
        ).count() == 3
        session.query(OnboardingInAppNotification).filter_by(tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.query(AuditEvent).filter_by(tenant_id=tenant_id, aggregate_id=case_id).delete(
            synchronize_session=False,
        )
        session.query(AssistedOnboardingFollowUpTask).filter_by(
            tenant_id=tenant_id,
            case_id=case_id,
        ).delete(synchronize_session=False)
        session.query(AssistedOnboardingContactActivity).filter_by(
            tenant_id=tenant_id,
            case_id=case_id,
        ).delete(synchronize_session=False)
        session.query(AssistedOnboardingCase).filter_by(id=case_id, tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.query(UserAccount).filter_by(id=representative_id, tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.commit()


def test_assisted_session_scheduling_detects_conflicts_and_allows_reschedule():
    import json

    from pesaguard_backend_pipeline.data_protection import encrypt_value

    tenant_id = f"assisted-session-{uuid.uuid4().hex[:8]}"
    first_case_id = f"assist-{uuid.uuid4().hex[:12]}"
    second_case_id = f"assist-{uuid.uuid4().hex[:12]}"
    representative_id = f"operations-{uuid.uuid4().hex[:12]}"
    manager_id = f"manager-{uuid.uuid4().hex[:12]}"
    now = datetime.now(UTC)
    with SessionLocal() as session:
        session.add(UserAccount(
            id=representative_id,
            tenant_id=tenant_id,
            username="Operations Representative",
            roles=["operator"],
            status="active",
        ))
        for case_id in (first_case_id, second_case_id):
            session.add(AssistedOnboardingCase(
                id=case_id,
                tenant_id=tenant_id,
                assigned_to_user_id=representative_id,
                created_by_user_id=manager_id,
                status="in_progress",
                encrypted_details=encrypt_value(json.dumps({})),
                created_at=now,
                updated_at=now,
            ))
        session.commit()

    manager = User(
        user_id=manager_id,
        username="onboarding-manager",
        tenant_id=tenant_id,
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
    )
    start = now + timedelta(days=2)
    end = start + timedelta(hours=1)
    first_payload = {
        "starts_at": start.isoformat(),
        "ends_at": end.isoformat(),
        "time_zone": "Africa/Nairobi",
        "session_type": "telephone",
    }
    create_session = onboarding_workflow_routes.create_assisted_case_session.__wrapped__
    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{first_case_id}/sessions",
        method="POST",
        json=first_payload,
    ):
        g.user = manager
        response, status = create_session(first_case_id)
    assert status == 201
    first_session_id = response.get_json()["session"]["id"]
    assert response.get_json()["business_notification_created"] is False

    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{second_case_id}/sessions",
        method="POST",
        json=first_payload,
    ):
        g.user = manager
        response, status = create_session(second_case_id)
    assert status == 409
    assert response.get_json()["error"] == "session_schedule_conflict"

    second_start = start + timedelta(hours=2)
    second_payload = {
        **first_payload,
        "starts_at": second_start.isoformat(),
        "ends_at": (second_start + timedelta(hours=1)).isoformat(),
    }
    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{second_case_id}/sessions",
        method="POST",
        json=second_payload,
    ):
        g.user = manager
        response, status = create_session(second_case_id)
    assert status == 201
    second_session_id = response.get_json()["session"]["id"]

    with SessionLocal() as session:
        first_case = session.query(AssistedOnboardingCase).filter_by(
            id=first_case_id,
            tenant_id=tenant_id,
        ).one()
        first_case.assigned_to_user_id = None
        session.commit()

    update_session = onboarding_workflow_routes.update_assisted_onboarding_session.__wrapped__
    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-sessions/{first_session_id}",
        method="PATCH",
        json={"status": "confirmed"},
    ):
        g.user = manager
        response, status = update_session(first_session_id)
    assert status == 200
    assert response.get_json()["session"]["status"] == "confirmed"

    overlapping_start = second_start + timedelta(minutes=30)
    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-sessions/{first_session_id}",
        method="PATCH",
        json={
            "starts_at": overlapping_start.isoformat(),
            "ends_at": (overlapping_start + timedelta(hours=1)).isoformat(),
            "time_zone": "Africa/Nairobi",
        },
    ):
        g.user = manager
        response, status = update_session(first_session_id)
    assert status == 409
    assert response.get_json()["error"] == "session_schedule_conflict"

    later_start = second_start + timedelta(hours=2)
    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-sessions/{first_session_id}",
        method="PATCH",
        json={
            "starts_at": later_start.isoformat(),
            "ends_at": (later_start + timedelta(hours=1)).isoformat(),
            "time_zone": "Africa/Nairobi",
        },
    ):
        g.user = manager
        response, status = update_session(first_session_id)
    assert status == 200
    assert response.get_json()["session"]["status"] == "rescheduled"

    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-sessions/{first_session_id}",
        method="PATCH",
        json={"status": "cancelled"},
    ):
        g.user = manager
        response, status = update_session(first_session_id)
    assert status == 200
    assert response.get_json()["session"]["status"] == "cancelled"

    list_sessions = onboarding_workflow_routes.list_assisted_case_sessions.__wrapped__
    with app.test_request_context(f"/auth/onboarding/admin/assisted-cases/{second_case_id}/sessions"):
        g.user = manager
        response, status = list_sessions(second_case_id)
    assert status == 200
    assert [item["id"] for item in response.get_json()["items"]] == [second_session_id]

    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{second_case_id}/sessions",
        method="POST",
        json={**second_payload, "time_zone": "Not/A_Timezone"},
    ):
        g.user = manager
        response, status = create_session(second_case_id)
    assert status == 400
    assert response.get_json()["error"] == "invalid_session_timezone"

    with SessionLocal() as session:
        assert session.query(OnboardingInAppNotification).filter_by(
            tenant_id=tenant_id,
            user_id=representative_id,
            notification_type="assisted_session",
        ).count() == 5
        assert session.query(AuditEvent).filter_by(
            tenant_id=tenant_id,
            aggregate_type="assisted_onboarding_case",
        ).count() == 5
        session.query(OnboardingInAppNotification).filter_by(tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.query(AuditEvent).filter_by(tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(AssistedOnboardingSession).filter_by(tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.query(AssistedOnboardingCase).filter(
            AssistedOnboardingCase.tenant_id == tenant_id,
            AssistedOnboardingCase.id.in_([first_case_id, second_case_id]),
        ).delete(synchronize_session=False)
        session.query(UserAccount).filter_by(
            id=representative_id,
            tenant_id=tenant_id,
        ).delete(synchronize_session=False)
        session.commit()


def test_mfa_policy_valid_json_empty_and_malformed_values(monkeypatch, caplog):
    monkeypatch.delenv("PESAGUARD_MFA_POLICY", raising=False)
    defaults = advanced_features._mfa_policy_for_tenant(None)

    monkeypatch.setenv("PESAGUARD_MFA_POLICY", "")
    with caplog.at_level("WARNING", logger="pesaguard.advanced_features"):
        empty = advanced_features._mfa_policy_for_tenant(None)
    assert empty == defaults
    assert not any("PESAGUARD_MFA_POLICY" in record.message for record in caplog.records)

    caplog.clear()
    monkeypatch.setenv("PESAGUARD_MFA_POLICY", '{"attempt_limit":7,"email_otp_for_login":false}')
    with caplog.at_level("WARNING", logger="pesaguard.advanced_features"):
        configured = advanced_features._mfa_policy_for_tenant(None)
    assert configured["attempt_limit"] == 7
    assert configured["email_otp_for_login"] is False
    assert not any("PESAGUARD_MFA_POLICY" in record.message for record in caplog.records)

    caplog.clear()
    monkeypatch.setenv("PESAGUARD_MFA_POLICY", "required_for_privileged")
    with caplog.at_level("WARNING", logger="pesaguard.advanced_features"):
        malformed = advanced_features._mfa_policy_for_tenant(None)
    assert malformed == defaults
    assert any(
        "PESAGUARD_MFA_POLICY is malformed" in record.message and "reason=" in record.message
        for record in caplog.records
    )

    caplog.clear()
    monkeypatch.setenv("PESAGUARD_MFA_POLICY", '{"attempt_limit":NaN}')
    with caplog.at_level("WARNING", logger="pesaguard.advanced_features"):
        nonstandard = advanced_features._mfa_policy_for_tenant(None)
    assert nonstandard == defaults
    assert any("non-standard JSON constant NaN" in record.message for record in caplog.records)


def test_refresh_endpoint_grace_accepts_a_parallel_stale_cookie_without_revoking_family(client):
    email = f"refresh-race-{uuid.uuid4().hex}@example.com"
    tenant_id = f"refresh-race-{uuid.uuid4().hex[:8]}"
    registration = client.post(
        "/auth/register",
        json={"username": "refresh-race", "email": email, "password": TEST_PASSWORD, "tenant_id": tenant_id},
    )
    assert registration.status_code == 201
    assert client.post(
        "/auth/verify-email",
        json={"email": email, "token": registration.get_json()["verification_token"], "tenant_id": tenant_id},
    ).status_code == 200
    login = client.post(
        "/auth/login",
        json={
            "username": email,
            "password": TEST_PASSWORD,
            "tenant_id": tenant_id,
            "device_id": "refresh-race-device",
        },
    )
    assert login.status_code == 200
    original_cookie = client.get_cookie("pesaguard_refresh_token").value

    first_refresh = client.post("/auth/refresh", json={})
    assert first_refresh.status_code == 200
    replacement_cookie = client.get_cookie("pesaguard_refresh_token").value
    assert replacement_cookie != original_cookie

    # Model a second tab that submitted the cookie it read just before the first
    # tab's Set-Cookie response arrived.
    client.set_cookie("pesaguard_refresh_token", original_cookie)
    racing_refresh = client.post("/auth/refresh", json={})
    assert racing_refresh.status_code == 409
    assert racing_refresh.get_json()["code"] == "refresh_rotation_in_progress"

    assert AuthRBAC.verify_refresh_token(replacement_cookie) is not None
