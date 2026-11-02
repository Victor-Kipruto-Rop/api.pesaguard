import pytest
from datetime import datetime, timedelta, timezone

from test_config import configure_test_database, patch_distributed_auth_rate_limiter

configure_test_database()

from action_audit import ActionAuditEntry
import app_4_advanced_features as advanced_features
from app_4_advanced_features import SessionLocal, app
from models import UserAccount, UserIdentity, UserSession


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setitem(app.config, "TESTING", True)
    monkeypatch.setitem(app.config, "PUBLIC_REGISTRATION_TENANT_ID", "login-tenant")
    with app.test_client() as test_client:
        yield test_client


@pytest.fixture(autouse=True)
def distributed_auth_rate_limiter(monkeypatch):
    patch_distributed_auth_rate_limiter(monkeypatch)


def _clean(email: str, tenant_id: str = "login-tenant"):
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).first()
        if account is not None:
            session.query(UserSession).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
            session.query(UserIdentity).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
            session.query(UserAccount).filter_by(id=account.id).delete(synchronize_session=False)
        session.commit()


def _login_and_verify_email_otp(client, payload):
    login = client.post("/auth/login", json=payload)
    if login.status_code != 401:
        return login
    challenge = login.get_json().get("error", {})
    if challenge.get("code") != "LOGIN_EMAIL_MFA_REQUIRED":
        return login
    code = challenge.get("verification_code")
    assert code, "Test login must expose the email OTP"
    return client.post(
        "/auth/login/email-otp/verify",
        json={
            "challenge_id": challenge["loginChallengeId"],
            "code": code,
            "tenant_id": payload.get("tenant_id") or challenge["loginChallengeTenantId"],
        },
    )


def test_login_uses_generic_failure_and_audits_authentication_events(client, monkeypatch):
    email = "login-user@example.com"
    tenant_id = "login-tenant"
    _clean(email, tenant_id)
    registration = client.post(
        "/auth/register",
        json={"username": "login-user", "email": email, "password": "StrongPass123!", "tenant_id": tenant_id},
    ).get_json()
    tenant_id = registration["user"]["tenant_id"]
    assert client.post(
        "/auth/verify-email",
        json={"email": email, "token": registration["verification_token"], "tenant_id": tenant_id},
    ).status_code == 200
    clock = [datetime.now(timezone.utc)]
    monkeypatch.setattr(advanced_features, "_now_utc", lambda: clock[0])

    unknown = client.post(
        "/auth/login",
        json={"username": "unknown@example.com", "password": "WrongPass123!", "tenant_id": tenant_id},
    )
    wrong_password = client.post(
        "/auth/login",
        json={"username": email, "password": "WrongPass123!", "tenant_id": tenant_id},
    )
    assert unknown.status_code == wrong_password.status_code == 401
    unknown_payload = unknown.get_json()
    wrong_password_payload = wrong_password.get_json()
    unknown_request_id = unknown_payload.pop("request_id")
    wrong_password_request_id = wrong_password_payload.pop("request_id")
    assert unknown_payload["error"] == wrong_password_payload["error"] == "invalid_credentials"
    assert unknown_payload["message"] == wrong_password_payload["message"] == (
        "Invalid email or password. Please try again or reset your password."
    )
    assert unknown.headers.get("Retry-After") is None
    assert wrong_password.headers.get("Retry-After") is None
    assert unknown_request_id != wrong_password_request_id
    early_success = client.post(
        "/auth/login",
        json={"username": email, "password": "StrongPass123!", "tenant_id": tenant_id},
    )
    assert early_success.status_code == unknown.status_code
    early_success_payload = early_success.get_json()
    early_success_payload.pop("request_id")
    assert early_success_payload == unknown_payload
    assert early_success.headers.get("Retry-After") is None
    clock[0] += timedelta(seconds=2)

    success = _login_and_verify_email_otp(
        client,
        {"username": email, "password": "StrongPass123!", "tenant_id": tenant_id, "device_id": "login-device"},
    )
    assert success.status_code == 200
    user_id = success.get_json()["user"]["id"]

    with SessionLocal() as session:
        assert session.query(UserSession).filter_by(user_id=user_id, tenant_id=tenant_id, active=True).first() is not None
        assert session.query(ActionAuditEntry).filter_by(action="login.failed").count() >= 2
        assert session.query(ActionAuditEntry).filter_by(action="login.succeeded", resource_id=user_id).count() >= 1
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).one()
        account.status = "locked"
        account.attributes = {
            **(account.attributes or {}),
            "locked_until": (clock[0] + timedelta(minutes=5)).isoformat(),
        }
        session.commit()

    locked = client.post(
        "/auth/login",
        json={"username": email, "password": "StrongPass123!", "tenant_id": tenant_id},
    )
    assert locked.status_code == unknown.status_code
    locked_payload = locked.get_json()
    locked_request_id = locked_payload.pop("request_id")
    assert locked_payload == unknown_payload
    assert locked_request_id != unknown_request_id

    missing = client.post("/auth/login", json={"tenant_id": tenant_id})
    assert missing.status_code == 401
    missing_payload = missing.get_json()
    assert missing_payload["error"] == "invalid_credentials"
    missing_payload.pop("request_id")
    assert missing_payload == unknown_payload
    _clean(email, tenant_id)
