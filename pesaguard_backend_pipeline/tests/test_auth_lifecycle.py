import uuid
from datetime import UTC, datetime, timedelta
from io import BytesIO
from types import SimpleNamespace

import app_4_advanced_features as advanced_features
import pytest
from app_4_advanced_features import SessionLocal, _totp_code, app
from auth_rbac import AuthRBAC, RefreshTokenRecord, RefreshTokenRotationInProgress, User, require_auth
from communications.models import CommunicationOtpChallenge
from flask import g
from models import (
    OnboardingEvidenceDocument,
    Organization,
    OrganizationMembership,
    PasswordCredential,
    PasswordHistory,
    PasswordResetState,
    UserAccount,
    UserIdentity,
    UserSession,
)
from werkzeug.exceptions import BadRequest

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
    evidence = client.get("/auth/onboarding/verification-documents", headers=headers).get_json()["documents"]
    assert len(evidence) == 1
    assert evidence[0]["storage_status"] == "stored"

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
        attributes["organization_verification"] = {"status": "verified"}
        account.attributes = attributes
        session.commit()

    completion_headers = {**headers, "Idempotency-Key": str(uuid.uuid4())}
    first = client.post("/auth/onboarding/complete", headers=completion_headers, json={})
    second = client.post("/auth/onboarding/complete", headers=completion_headers, json={})
    assert first.status_code == 200, first.get_data(as_text=True)
    assert second.status_code == 200
    assert first.get_json()["organization_id"] == second.get_json()["organization_id"]
    assert [payload["template"] for payload in email_payloads] == [
        "onboarding_saved_reminder",
        "workspace_activated",
    ]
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
        assert account.attributes["onboarding_completed"] is True
        assert account.attributes["onboarding_current_step"] == "complete"
    final = client.get("/auth/onboarding", headers=headers).get_json()
    assert final["onboarding_required"] is False
    assert final["current_step"] == "complete"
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
        session.query(Organization).filter_by(owner_user_id=user_id, tenant_id=tenant_id).delete()
        session.query(UserSession).filter_by(user_id=user_id, tenant_id=tenant_id).delete()
        session.query(UserIdentity).filter_by(email=email, tenant_id=tenant_id).delete()
        session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).delete()
        session.commit()


def test_verification_review_submission_and_decision_are_idempotent(client, monkeypatch):
    verification_email_payloads = []
    monkeypatch.setattr(
        advanced_features,
        "dispatch_email_template",
        lambda payload: verification_email_payloads.append(dict(payload))
        or SimpleNamespace(ok=True, message_id="verification-update", error_code=None),
    )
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
    assert len(verification_email_payloads) == 1
    assert verification_email_payloads[0]["template"] == "verification_status"
    assert verification_email_payloads[0]["status"] == "VERIFIED"
    assert "Evidence matches the submitted profile." not in str(verification_email_payloads[0])
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).one()
        assert account.attributes["organization_verification"]["status"] == "verified", (
            account.attributes["organization_verification"]
        )
        assert account.attributes["organization_verification"]["review_decision"]["idempotency_key"] == "review-decision-1"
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
            "X-Forwarded-For": "203.0.113.17",
            "CF-IPCountry": "KE",
        },
        json={"email": email, "password": TEST_PASSWORD, "tenant_id": tenant_id},
    )
    assert login.status_code == 200
    assert len(login_alert_calls) == 1
    assert login_alert_calls[0]["ip_address"] == "203.0.113.17"
    assert login_alert_calls[0]["country"] == "KE"
    assert login_alert_calls[0]["device"] == "Chrome on Windows"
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


def test_login_alert_device_names_cover_mobile_and_linux_user_agents():
    assert advanced_features._login_alert_device(
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Version/17.0 Mobile Safari/604.1",
    ) == "Safari on iPhone"
    assert advanced_features._login_alert_device(
        "Mozilla/5.0 (X11; Linux x86_64) Firefox/124.0",
    ) == "Firefox on Linux"


def test_session_expiry_step_up_issues_and_verifies_a_fresh_otp(client, monkeypatch):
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
    assert challenge.get_json()["delivery_status"] == "SENT"
    assert len(delivered_codes) == 1

    invalid = client.post(
        "/auth/session-step-up/verify",
        json={"identifier": username, "tenant_id": tenant_id, "code": "000000"},
    )
    assert invalid.status_code == 400
    assert invalid.get_json()["error"]["details"]["remaining_attempts"] == 4

    verified = client.post(
        "/auth/session-step-up/verify",
        json={"identifier": username, "tenant_id": tenant_id, "code": delivered_codes[0]},
    )
    assert verified.status_code == 200
    assert verified.get_json()["redirectTo"] == "/transactions?q=failed"
    assert verified.get_json()["email_verified"] is True
    assert verified.get_json()["onboarding_completed"] is True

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
    verified = client.post(
        "/auth/verify-email",
        json={
            "email": email,
            "token": registration.get_json()["verification_token"],
            "tenant_id": tenant_id,
        },
    )
    assert verified.status_code == 200
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(username=username, tenant_id=tenant_id).one()
        attrs = dict(account.attributes or {})
        attrs["onboarding_completed"] = True
        account.attributes = attrs
        session.commit()

    delivered_codes = []
    alerts = []
    monkeypatch.setattr(
        advanced_features,
        "send_login_security_otp_email",
        lambda **kwargs: delivered_codes.append(kwargs["code"]) or SimpleNamespace(ok=True),
    )
    monkeypatch.setattr(
        advanced_features,
        "send_excess_otp_attempts_email",
        lambda **kwargs: alerts.append(kwargs) or SimpleNamespace(ok=True),
    )
    challenge = client.post(
        "/auth/session-step-up",
        json={"identifier": username, "tenant_id": tenant_id},
    )
    assert challenge.status_code == 202
    assert len(delivered_codes) == 1

    responses = [
        client.post(
            "/auth/session-step-up/verify",
            json={"identifier": username, "tenant_id": tenant_id, "code": "000000"},
        )
        for _ in range(5)
    ]

    assert [response.status_code for response in responses] == [400, 400, 400, 400, 423]
    assert len(alerts) == 1
    assert alerts[0]["to"] == email
    assert alerts[0]["purpose"] == "session step up"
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

    clock = [datetime.now(UTC)]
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
    assert missing_mfa.status_code == 403
    assert missing_mfa.get_json()["error"] == "login_email_mfa_required"
    assert missing_mfa.get_json()["login_challenge_id"]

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

    email_challenge = client.post("/auth/mfa/email/request", headers=headers, json={})
    assert email_challenge.status_code == 201, email_challenge.get_data(as_text=True)
    email_body = email_challenge.get_json()
    email_verified = client.post(
        "/auth/mfa/email/verify",
        headers=headers,
        json={"challenge_id": email_body["challenge_id"], "code": email_body["verification_code"]},
    )
    assert email_verified.status_code == 200
    assert email_verified.get_json()["verified"] is True

    reset_request = client.post("/auth/mfa/reset/request", headers=headers, json={})
    assert reset_request.status_code == 201
    reset_body = reset_request.get_json()
    reset_confirm = client.post(
        "/auth/mfa/reset/confirm",
        headers=headers,
        json={"challenge_id": reset_body["challenge_id"], "code": reset_body["verification_code"]},
    )
    assert reset_confirm.status_code == 200, reset_confirm.get_data(as_text=True)

    after_reset = client.post(
        "/auth/login",
        json={"username": email, "password": "OriginalPass123!", "tenant_id": tenant_id},
    )
    assert after_reset.status_code == 200

    _clean_user_email(email, tenant_id)
