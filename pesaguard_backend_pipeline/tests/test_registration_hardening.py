import re
import uuid
from datetime import timedelta

import pytest
from sqlalchemy.orm import Session as SQLAlchemySession

import app_4_advanced_features as advanced_features
from email_branding import render_branded_email_html
from resend_email import ResendEmailClient
from test_config import configure_test_database

configure_test_database()

from action_audit import ActionAuditEntry
from app_4_advanced_features import SessionLocal, _registration_tenant_id, app
from models import EmailNotification, PasswordlessChallenge, UserAccount, UserIdentity
from tenant_context import current_tenant_id, tenant_scope


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setitem(app.config, "TESTING", True)
    monkeypatch.setitem(app.config, "PUBLIC_REGISTRATION_TENANT_ID", "registration-tenant")
    with app.test_client() as test_client:
        yield test_client


def _clean(email: str, tenant_id: str = "registration-tenant"):
    tenant_ids = {tenant_id, _registration_tenant_id(email)}
    for scoped_tenant_id in tenant_ids:
        with tenant_scope(scoped_tenant_id), SessionLocal() as session:
            accounts = session.query(UserAccount).filter_by(tenant_id=scoped_tenant_id).all()
            user_ids = [account.id for account in accounts if account.email == email]
            if user_ids:
                session.query(PasswordlessChallenge).filter(
                    PasswordlessChallenge.user_id.in_(user_ids),
                    PasswordlessChallenge.tenant_id == scoped_tenant_id,
                ).delete(synchronize_session=False)
            session.query(EmailNotification).filter_by(
                recipient_email=email, tenant_id=scoped_tenant_id
            ).delete(synchronize_session=False)
            session.query(UserIdentity).filter_by(
                email=email, tenant_id=scoped_tenant_id
            ).delete(synchronize_session=False)
            session.query(UserAccount).filter_by(
                email=email, tenant_id=scoped_tenant_id
            ).delete(synchronize_session=False)
            session.commit()


def test_registration_normalization_duplicate_generic_response_and_audit(client):
    email = "register@example.com"
    configured_tenant_id = "registration-tenant"
    _clean(email)

    first = client.post(
        "/auth/register",
        json={"username": "register-user", "email": "  REGISTER@EXAMPLE.COM ", "password": "StrongPass123!", "tenant_id": configured_tenant_id},
    )
    assert first.status_code == 201, first.get_data(as_text=True)
    account_tenant_id = first.get_json()["user"]["tenant_id"]
    assert account_tenant_id == _registration_tenant_id(email)
    token = first.get_json()["verification_token"]
    assert re.fullmatch(r"\d{6}", token)

    duplicate_pending = client.post(
        "/auth/register",
        json={"username": "register-user", "email": email, "password": "StrongPass123!", "tenant_id": configured_tenant_id},
    )
    assert duplicate_pending.status_code == 202

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=account_tenant_id).one()
        assert account.roles == ["org-admin"]
        assert "manage:providers" in account.permissions
        assert "manage:all_tenants" not in account.permissions
        challenge = session.query(PasswordlessChallenge).filter_by(
            user_id=account.id,
            tenant_id=account_tenant_id,
            status="pending",
        ).one()
        assert challenge.token_hash == advanced_features._password_reset_token_hash(token)
        assert session.query(EmailNotification).filter_by(
            recipient_email=email,
            tenant_id=account_tenant_id,
            report_type="email_verification",
        ).count() == 1

    resend = client.post("/auth/verify-email/resend", json={"email": email, "tenant_id": account_tenant_id})
    assert resend.status_code == 202
    assert "verification_token" not in resend.get_json()
    assert client.post("/auth/verify-email", json={"email": email, "token": token, "tenant_id": account_tenant_id}).status_code == 200

    duplicate_active = client.post(
        "/auth/register",
        json={"username": "another-name", "email": email, "password": "StrongPass123!", "tenant_id": configured_tenant_id},
    )
    assert duplicate_active.status_code == 202
    assert duplicate_active.get_json() == {"status": "accepted", "tenant_id": configured_tenant_id}

    with SessionLocal() as session:
        identity = session.query(UserIdentity).filter_by(email=email, tenant_id=account_tenant_id).one()
        assert identity.email == "register@example.com"
        assert session.query(ActionAuditEntry).filter_by(action="registration.created", resource_id=identity.user_id).count() == 1
        assert session.query(ActionAuditEntry).filter_by(action="registration.duplicate", resource_id=identity.user_id).count() == 2

    _clean(email, account_tenant_id)


def test_check_email_only_matches_active_accounts_and_is_tenant_scoped(client):
    email = f"email-lookup-{uuid.uuid4().hex[:8]}@example.com"
    tenant_id = "registration-tenant"
    _clean(email)

    unknown = client.post(
        "/auth/check-email",
        json={"email": email, "tenant_id": tenant_id},
        environ_base={"REMOTE_ADDR": "198.51.100.41"},
    )
    assert unknown.status_code == 200
    assert unknown.get_json() == {"exists": False}

    registration = client.post(
        "/auth/register",
        json={"username": "email-lookup-user", "email": email, "password": "StrongPass123!", "tenant_id": tenant_id},
    )
    assert registration.status_code == 201
    tenant_id = registration.get_json()["user"]["tenant_id"]

    pending = client.post(
        "/auth/check-email",
        json={"email": email, "tenant_id": tenant_id},
        environ_base={"REMOTE_ADDR": "198.51.100.42"},
    )
    assert pending.status_code == 200
    assert pending.get_json() == {"exists": False}

    verification = client.post(
        "/auth/verify-email",
        json={"email": email, "token": registration.get_json()["verification_token"], "tenant_id": tenant_id},
    )
    assert verification.status_code == 200

    active = client.post(
        "/auth/check-email",
        json={"email": email, "tenant_id": tenant_id},
        environ_base={"REMOTE_ADDR": "198.51.100.43"},
    )
    assert active.status_code == 200
    assert active.get_json() == {"exists": True}

    other_tenant = client.post(
        "/auth/check-email",
        json={"email": email, "tenant_id": "other-tenant"},
        environ_base={"REMOTE_ADDR": "198.51.100.44"},
    )
    assert other_tenant.status_code == 200
    assert other_tenant.get_json() == {"exists": False}

    _clean(email)


def test_check_email_is_rate_limited_to_five_requests_per_minute(client):
    email = f"email-lookup-rate-{uuid.uuid4().hex[:8]}@example.com"
    tenant_id = f"lookup-rate-{uuid.uuid4().hex[:8]}"
    remote_ip = "198.51.100.50"

    for _ in range(5):
        response = client.post(
            "/auth/check-email",
            json={"email": email, "tenant_id": tenant_id},
            environ_base={"REMOTE_ADDR": remote_ip},
        )
        assert response.status_code == 200
        assert response.get_json() == {"exists": False}

    limited = client.post(
        "/auth/check-email",
        json={"email": email, "tenant_id": tenant_id},
        environ_base={"REMOTE_ADDR": remote_ip},
    )
    assert limited.status_code == 429


def test_registration_rejects_caller_selected_tenant(client):
    email = f"tenant-spoof-{uuid.uuid4().hex[:8]}@example.com"
    configured_tenant = "registration-tenant"
    requested_tenant = "another-tenant"

    response = client.post(
        "/auth/register",
        json={
            "username": "tenant-spoof",
            "email": email,
            "password": "StrongPass123!",
            "tenant_id": requested_tenant,
        },
    )

    assert response.status_code == 400
    assert response.get_json()["error"] == "tenant_selection_not_allowed"
    with SessionLocal() as session:
        assert session.query(UserAccount).filter_by(email=email, tenant_id=configured_tenant).count() == 0
        assert session.query(UserAccount).filter_by(email=email, tenant_id=requested_tenant).count() == 0


def test_production_registration_requires_server_configured_tenant(client, monkeypatch):
    monkeypatch.delitem(app.config, "PUBLIC_REGISTRATION_TENANT_ID")
    monkeypatch.delenv("PESAGUARD_PUBLIC_REGISTRATION_TENANT_ID", raising=False)
    monkeypatch.delenv("TENANT_ID", raising=False)
    monkeypatch.setattr(advanced_features, "_is_production_environment", lambda: True)

    response = client.post(
        "/auth/register",
        json={
            "username": "unconfigured-registration",
            "email": f"unconfigured-{uuid.uuid4().hex[:8]}@example.com",
            "password": "StrongPass123!",
        },
    )

    assert response.status_code == 503
    assert response.get_json()["error"] == "registration_unavailable"


def test_invalid_server_registration_tenant_fails_closed(client, monkeypatch):
    monkeypatch.setitem(app.config, "PUBLIC_REGISTRATION_TENANT_ID", "invalid tenant")

    response = client.post(
        "/auth/register",
        json={
            "username": "invalid-tenant-registration",
            "email": f"invalid-tenant-{uuid.uuid4().hex[:8]}@example.com",
            "password": "StrongPass123!",
        },
    )

    assert response.status_code == 503
    assert response.get_json()["error"] == "registration_unavailable"


@pytest.mark.parametrize("payload", [[], "not-json"])
def test_registration_rejects_non_object_json_body(client, payload):
    if payload == "not-json":
        response = client.post(
            "/auth/register",
            data="{",
            content_type="application/json",
        )
    else:
        response = client.post("/auth/register", json=payload)

    assert response.status_code == 400
    assert response.get_json()["error"] == "invalid_request"


def test_public_auth_lookup_scopes_database_work_to_requested_tenant():
    scoped_lookup = advanced_features._tenant_scoped_request(current_tenant_id)

    with app.test_request_context("/auth/login", json={"tenant_id": "auth-lookup-tenant"}):
        assert scoped_lookup() == "auth-lookup-tenant"

    assert current_tenant_id() is None


def test_honeypot_and_resend_single_use_attempt_limit(client):
    email = "resend@example.com"
    tenant_id = "registration-tenant"
    _clean(email)

    bot = client.post(
        "/auth/register",
        json={"username": "bot", "email": email, "password": "StrongPass123!", "tenant_id": tenant_id, "website": "https://bot.invalid"},
    )
    assert bot.status_code == 202
    with SessionLocal() as session:
        assert session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).count() == 0

    created = client.post(
        "/auth/register",
        json={"username": "resend-user", "email": email, "password": "StrongPass123!", "tenant_id": tenant_id},
    )
    assert created.status_code == 201
    tenant_id = created.get_json()["user"]["tenant_id"]
    old_token = created.get_json()["verification_token"]

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        challenge = session.query(PasswordlessChallenge).filter_by(
            user_id=account.id,
            tenant_id=tenant_id,
            status="pending",
        ).one()
        challenge.expires_at = advanced_features._now_utc() - timedelta(seconds=1)
        session.commit()

    resent = client.post("/auth/verify-email/resend", json={"email": email, "tenant_id": tenant_id})
    assert resent.status_code == 202
    new_token = resent.get_json()["verification_token"]
    assert new_token != old_token
    assert client.post("/auth/verify-email", json={"email": email, "token": old_token, "tenant_id": tenant_id}).status_code == 400

    for _ in range(3):
        assert client.post("/auth/verify-email", json={"email": email, "token": "wrong-token", "tenant_id": tenant_id}).status_code == 400
    locked = client.post("/auth/verify-email", json={"email": email, "token": "wrong-token", "tenant_id": tenant_id})
    assert locked.status_code == 429
    assert locked.get_json()["error"] == "email_verification_locked"
    assert client.post("/auth/verify-email", json={"email": email, "token": new_token, "tenant_id": tenant_id}).status_code == 429

    _clean(email)


def test_resend_preserves_active_code_and_reissues_only_after_expiry(client, monkeypatch):
    email = f"verification-resend-{uuid.uuid4().hex[:8]}@example.com"
    _clean(email)
    registration = client.post(
        "/auth/register",
        json={"username": "verification-resend", "email": email, "password": "StrongPass123!", "tenant_id": "registration-tenant"},
    )
    assert registration.status_code == 201
    tenant_id = registration.get_json()["user"]["tenant_id"]
    original_token = registration.get_json()["verification_token"]
    sent_tokens = []
    monkeypatch.setattr(
        advanced_features,
        "_deliver_verification_email",
        lambda tenant, user, recipient, token: sent_tokens.append(token) or True,
    )

    active_resend = client.post("/auth/verify-email/resend", json={"email": email, "tenant_id": tenant_id})
    assert active_resend.status_code == 202
    assert "verification_token" not in active_resend.get_json()
    assert sent_tokens == []

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        challenge = session.query(PasswordlessChallenge).filter_by(
            user_id=account.id,
            tenant_id=tenant_id,
            status="pending",
        ).one()
        assert challenge.token_hash == advanced_features._password_reset_token_hash(original_token)
        challenge.expires_at = advanced_features._now_utc() - timedelta(seconds=1)
        session.commit()

    expired_resend = client.post("/auth/verify-email/resend", json={"email": email, "tenant_id": tenant_id})
    assert expired_resend.status_code == 202
    replacement_token = expired_resend.get_json()["verification_token"]
    assert replacement_token != original_token
    assert sent_tokens == [replacement_token]

    repeated_resend = client.post("/auth/verify-email/resend", json={"email": email, "tenant_id": tenant_id})
    assert repeated_resend.status_code == 202
    assert "verification_token" not in repeated_resend.get_json()
    assert sent_tokens == [replacement_token]

    verified = client.post(
        "/auth/verify-email",
        json={"email": email, "token": replacement_token, "tenant_id": tenant_id},
    )
    assert verified.status_code == 200
    _clean(email, tenant_id)


def test_verification_delivery_failure_is_persisted_and_revokes_challenge(client, monkeypatch):
    email = f"delivery-failure-{uuid.uuid4().hex[:8]}@example.com"
    tenant_id = "registration-tenant"
    _clean(email)
    monkeypatch.setattr(advanced_features, "runtime_environment", lambda: "production")
    monkeypatch.setattr(advanced_features.email_service, "configuration_error", lambda: None)
    monkeypatch.setattr(
        "app_4_advanced_features.email_service._send_email",
        lambda *args, **kwargs: (False, "smtp unavailable"),
    )

    response = client.post(
        "/auth/register",
        json={"username": "delivery-failure", "email": email, "password": "StrongPass123!", "tenant_id": tenant_id},
    )

    assert response.status_code == 503
    assert response.get_json()["error"] == "email_delivery_failed"
    assert "verification_token" not in response.get_json()
    tenant_id = _registration_tenant_id(email)

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        challenge = session.query(PasswordlessChallenge).filter_by(user_id=account.id, tenant_id=tenant_id).one()
        delivery = session.query(EmailNotification).filter_by(recipient_email=email, report_type="email_verification").one()
        assert challenge.status == "delivery_failed"
        assert delivery.status == "failed"
        assert delivery.error_message == "smtp unavailable"

    _clean(email)


def test_successful_verification_delivery_is_not_reported_as_registration_failure_when_audit_write_fails(
    client, monkeypatch
):
    email = f"delivery-audit-failure-{uuid.uuid4().hex[:8]}@example.com"
    _clean(email)
    monkeypatch.setattr(advanced_features, "runtime_environment", lambda: "production")
    monkeypatch.setattr(advanced_features.email_service, "configuration_error", lambda: None)
    delivered_recipients = []
    monkeypatch.setattr(
        advanced_features.email_service,
        "_send_email",
        lambda recipient, *args, **kwargs: delivered_recipients.append(recipient) or (True, None),
    )

    original_commit = SQLAlchemySession.commit

    def fail_verification_email_audit_commit(session):
        if any(isinstance(record, EmailNotification) for record in session.new):
            raise RuntimeError("notification audit database unavailable")
        return original_commit(session)

    monkeypatch.setattr(SQLAlchemySession, "commit", fail_verification_email_audit_commit)

    response = client.post(
        "/auth/register",
        json={"username": "delivery-audit-failure", "email": email, "password": "StrongPass123!"},
    )

    assert delivered_recipients == [email]
    assert response.status_code == 201, response.get_data(as_text=True)
    assert response.get_json()["status"] == "success"
    assert response.get_json()["user"]["email"] == email
    _clean(email, _registration_tenant_id(email))


def test_registration_internal_failures_return_server_error(client, monkeypatch):
    monkeypatch.setattr(
        advanced_features,
        "_register_local_user",
        lambda data: {"error": "registration_failed", "message": "Registration failed."},
    )

    response = client.post(
        "/auth/register",
        json={"username": "registration-failure", "email": "registration-failure@example.com", "password": "StrongPass123!"},
    )

    assert response.status_code == 500
    assert response.get_json()["error"] == "registration_failed"


def test_development_registration_sends_verification_through_resend_without_returning_token(client, monkeypatch):
    email = f"resend-dev-{uuid.uuid4().hex[:8]}@example.com"
    tenant_id = "registration-tenant"
    _clean(email)
    monkeypatch.setattr(advanced_features, "runtime_environment", lambda: "development")
    service = advanced_features.email_service
    monkeypatch.setattr(service, "email_provider", "resend")
    monkeypatch.setattr(service, "resend_client", ResendEmailClient(api_key="re_test_key"))
    monkeypatch.setattr(service, "from_email", "no-reply@pesaguard.co.ke")
    delivered_messages = []

    def capture_email(recipient, subject, html, text, **kwargs):
        delivered_messages.append((recipient, subject, html, text, kwargs))
        return True, None

    monkeypatch.setattr(service, "_send_email", capture_email)

    response = client.post(
        "/auth/register",
        json={
            "username": "resend-dev-user",
            "email": email,
            "password": "StrongPass123!",
            "display_name": "Amina <Admin>",
            "tenant_id": tenant_id,
        },
    )

    assert response.status_code == 201
    assert response.get_json()["status"] == "success"
    assert "verification_token" not in response.get_json()
    tenant_id = response.get_json()["user"]["tenant_id"]
    assert len(delivered_messages) == 1
    recipient, subject, html, message, options = delivered_messages[0]
    assert recipient == email
    assert subject == "Your PesaGuard Verification Code"
    code_match = re.search(r"Your PesaGuard verification code is:\s*(\d{6})", message)
    assert code_match
    assert "Please use the following 6-digit code to complete your registration" in message
    assert "This code is valid for the next 15 minutes." in message
    assert options["theme"] == "verification"
    branded_html = render_branded_email_html(
        subject,
        html_body=html,
        text_body=message,
        preheader=options["preheader"],
        theme=options["theme"],
    )
    assert "https://pesaguard.co.ke/favicon.svg" in branded_html
    assert "background-color:#202833" in branded_html
    assert "Verify your account" in branded_html
    assert "Hello, Amina &lt;Admin&gt;" in branded_html
    assert "Hello, Amina <Admin>" not in branded_html
    token = code_match.group(1)
    with SessionLocal() as session:
        challenge = session.query(PasswordlessChallenge).filter_by(
            user_id=response.get_json()["user"]["id"],
            tenant_id=tenant_id,
            status="pending",
        ).one()
        assert 899 <= (challenge.expires_at - challenge.created_at).total_seconds() <= 900
    verification = client.post(
        "/auth/verify-email",
        json={"email": email, "token": token, "tenant_id": tenant_id},
    )
    assert verification.status_code == 200
    with SessionLocal() as session:
        delivery = session.query(EmailNotification).filter_by(
            recipient_email=email,
            tenant_id=tenant_id,
            report_type="email_verification",
        ).one()
        assert delivery.status == "sent"
    _clean(email)


def test_development_password_reset_uses_email_delivery_without_returning_token(client, monkeypatch):
    email = f"resend-reset-{uuid.uuid4().hex[:8]}@example.com"
    tenant_id = "registration-tenant"
    _clean(email)
    registration = client.post(
        "/auth/register",
        json={
            "username": "resend-reset-user",
            "email": email,
            "password": "StrongPass123!",
            "tenant_id": tenant_id,
        },
    )
    assert registration.status_code == 201
    tenant_id = registration.get_json()["user"]["tenant_id"]
    assert client.post(
        "/auth/verify-email",
        json={
            "email": email,
            "token": registration.get_json()["verification_token"],
            "tenant_id": tenant_id,
        },
    ).status_code == 200

    monkeypatch.setattr(advanced_features, "runtime_environment", lambda: "development")
    monkeypatch.setenv("PESAGUARD_APP_BASE_URL", "http://127.0.0.1:5174")
    service = advanced_features.email_service
    monkeypatch.setattr(service, "email_provider", "resend")
    monkeypatch.setattr(service, "resend_client", ResendEmailClient(api_key="re_test_key"))
    monkeypatch.setattr(service, "from_email", "no-reply@pesaguard.co.ke")
    delivered_messages = []
    monkeypatch.setattr(
        service,
        "_send_email",
        lambda recipient, subject, html, text, **kwargs: (
            delivered_messages.append((recipient, subject, text)) or (True, None)
        ),
    )

    response = client.post(
        "/auth/password-reset/request",
        json={"email": email, "tenant_id": tenant_id},
    )

    assert response.status_code == 200
    assert response.get_json() == {"status": "accepted"}
    assert len(delivered_messages) == 1
    assert delivered_messages[0][0:2] == (email, "Reset your PesaGuard password")
    assert "http://127.0.0.1:5174/reset-password?token=" in delivered_messages[0][2]
    assert "password-reset token within" not in delivered_messages[0][2]
    with SessionLocal() as session:
        delivery = session.query(EmailNotification).filter_by(
            recipient_email=email,
            tenant_id=tenant_id,
            report_type="password_reset",
        ).one()
        assert delivery.status == "sent"
    _clean(email)
