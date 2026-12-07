import uuid
from datetime import datetime, timedelta, timezone

import pytest

from test_config import configure_test_database

configure_test_database()

from action_audit import ActionAuditEntry
import app_4_advanced_features as advanced_features
from app_4_advanced_features import SessionLocal, app
from models import PasswordCredential, UserAccount, UserIdentity, UserSession


def _create_password_account(email: str, tenant_id: str, status: str = "active") -> str:
    user_id = f"user_{uuid.uuid4().hex}"
    now = datetime.now(timezone.utc)
    with SessionLocal() as session:
        session.add(UserAccount(
            id=user_id,
            tenant_id=tenant_id,
            username=email,
            email=email,
            roles=["operator"],
            permissions=[],
            attributes={"email_verified": True, "onboarding_completed": True},
            status=status,
        ))
        session.add(PasswordCredential(
            credential_id=f"cred_{uuid.uuid4().hex}",
            user_id=user_id,
            tenant_id=tenant_id,
            password_hash=advanced_features._argon2_hash_password("StrongPass123!"),
            algorithm="argon2id",
            parameters=advanced_features._ARGON2_PARAMETERS,
            version=1,
            status="ACTIVE",
            created_at=now,
            changed_at=now,
            expires_at=now + timedelta(days=90),
        ))
        session.commit()
    return user_id


@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


def _clean(email: str, tenant_id: str = "login-tenant"):
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).first()
        if account is not None:
            session.query(UserSession).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
            session.query(PasswordCredential).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
            session.query(UserIdentity).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
            session.query(UserAccount).filter_by(id=account.id).delete(synchronize_session=False)
        session.commit()


def test_login_requires_an_email_address_and_normalizes_it(client, monkeypatch):
    email = "email-only@example.com"
    tenant_id = "email-only-tenant"
    _clean(email, tenant_id)
    user_id = _create_password_account(email, tenant_id)
    with SessionLocal() as session:
        account = session.get(UserAccount, user_id)
        account.username = "email-only-user"
        session.commit()
    monkeypatch.setattr(
        advanced_features,
        "_assess_login_risk",
        lambda *_args, **_kwargs: ({"action": "allow", "risk_level": "low", "risk_score": 0, "signals": {}}, False),
    )
    monkeypatch.setattr(advanced_features, "_queue_suspicious_sign_in_alert", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(advanced_features, "_send_login_detected_alert", lambda *_args, **_kwargs: None)

    username_login = client.post(
        "/auth/login",
        json={"username": "email-only-user", "password": "StrongPass123!", "tenant_id": tenant_id},
    )
    assert username_login.status_code == 401

    email_login = client.post(
        "/auth/login",
        json={"email": "  EMAIL-ONLY@EXAMPLE.COM ", "password": "StrongPass123!"},
    )
    assert email_login.status_code == 200
    _clean(email, tenant_id)


def test_password_login_creates_session_and_records_authentication_method(client, monkeypatch):
    email = "password-audit@example.com"
    tenant_id = "password-audit-tenant"
    _clean(email, tenant_id)
    user_id = _create_password_account(email, tenant_id)
    monkeypatch.setattr(
        advanced_features,
        "_assess_login_risk",
        lambda *_args, **_kwargs: ({"action": "allow", "risk_level": "low", "risk_score": 0, "signals": {}}, False),
    )
    monkeypatch.setattr(advanced_features, "_queue_suspicious_sign_in_alert", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(advanced_features, "_send_login_detected_alert", lambda *_args, **_kwargs: None)

    response = client.post(
        "/auth/login",
        json={"email": email, "password": "StrongPass123!", "tenant_id": tenant_id},
    )
    assert response.status_code == 200
    with SessionLocal() as session:
        active_session = session.query(UserSession).filter_by(
            user_id=user_id,
            tenant_id=tenant_id,
            active=True,
        ).one()
        success_event = session.query(ActionAuditEntry).filter_by(
            action="login.succeeded",
            resource_id=user_id,
        ).one()
        assert active_session.authentication_method == "password"
        assert success_event.actor_authentication_method == "password"
    _clean(email, tenant_id)


def test_password_mfa_login_records_the_completed_authentication_method(client, monkeypatch):
    email = "password-mfa-audit@example.com"
    tenant_id = "password-mfa-audit-tenant"
    _clean(email, tenant_id)
    user_id = _create_password_account(email, tenant_id)
    with SessionLocal() as session:
        account = session.get(UserAccount, user_id)
        account.mfa_enabled = True
        session.commit()
    monkeypatch.setattr(
        advanced_features,
        "_assess_login_risk",
        lambda *_args, **_kwargs: ({"action": "allow", "risk_level": "low", "risk_score": 0, "signals": {}}, False),
    )
    monkeypatch.setattr(advanced_features, "_queue_suspicious_sign_in_alert", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(advanced_features, "_send_login_detected_alert", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(advanced_features, "_verify_mfa_code", lambda *_args, **_kwargs: True)

    response = client.post(
        "/auth/login",
        json={
            "email": email,
            "password": "StrongPass123!",
            "mfa_code": "123456",
            "tenant_id": tenant_id,
        },
    )
    assert response.status_code == 200
    with SessionLocal() as session:
        active_session = session.query(UserSession).filter_by(
            user_id=user_id,
            tenant_id=tenant_id,
            active=True,
        ).one()
        success_event = session.query(ActionAuditEntry).filter_by(
            action="login.succeeded",
            resource_id=user_id,
        ).one()
        assert active_session.authentication_method == "password+mfa"
        assert success_event.actor_authentication_method == "password+mfa"
    _clean(email, tenant_id)


def test_locked_account_returns_a_retryable_lockout_response(client):
    email = "locked-login@example.com"
    tenant_id = "locked-login-tenant"
    _clean(email, tenant_id)
    user_id = _create_password_account(email, tenant_id, "locked")
    locked_until = datetime.now(timezone.utc) + timedelta(minutes=5)
    with SessionLocal() as session:
        account = session.get(UserAccount, user_id)
        account.attributes = {
            **(account.attributes or {}),
            "locked_until": locked_until.isoformat(),
        }
        session.commit()

    response = client.post(
        "/auth/login",
        json={"email": email, "password": "StrongPass123!", "tenant_id": tenant_id},
    )
    assert response.status_code == 423
    assert response.get_json()["error"] == "account_locked"
    assert int(response.headers["Retry-After"]) > 0
    _clean(email, tenant_id)


def test_login_requires_tenant_when_email_matches_multiple_accounts(client, monkeypatch):
    email = "shared-login@example.com"
    tenant_ids = ("shared-login-tenant-a", "shared-login-tenant-b")
    for tenant_id in tenant_ids:
        _clean(email, tenant_id)
        _create_password_account(email, tenant_id)
    monkeypatch.setattr(
        advanced_features,
        "_assess_login_risk",
        lambda *_args, **_kwargs: ({"action": "allow", "risk_level": "low", "risk_score": 0, "signals": {}}, False),
    )
    monkeypatch.setattr(advanced_features, "_queue_suspicious_sign_in_alert", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(advanced_features, "_send_login_detected_alert", lambda *_args, **_kwargs: None)

    ambiguous_login = client.post(
        "/auth/login",
        json={"email": email, "password": "StrongPass123!"},
    )
    assert ambiguous_login.status_code == 401

    scoped_login = client.post(
        "/auth/login",
        json={"email": email, "password": "StrongPass123!", "tenant_id": tenant_ids[0]},
    )
    assert scoped_login.status_code == 200
    assert scoped_login.get_json()["tenant_id"] == tenant_ids[0]
    for tenant_id in tenant_ids:
        _clean(email, tenant_id)


def test_login_uses_generic_failure_and_audits_authentication_events(client, monkeypatch):
    email = "login-user@example.com"
    tenant_id = "login-tenant"
    _clean(email, tenant_id)
    user_id = _create_password_account(email, tenant_id)
    clock = [datetime.now(timezone.utc)]
    monkeypatch.setattr(advanced_features, "_now_utc", lambda: clock[0])
    monkeypatch.setattr(
        advanced_features,
        "_assess_login_risk",
        lambda *_args, **_kwargs: ({"action": "allow", "risk_level": "low", "risk_score": 0, "signals": {}}, False),
    )
    monkeypatch.setattr(advanced_features, "_queue_suspicious_sign_in_alert", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(advanced_features, "_send_login_detected_alert", lambda *_args, **_kwargs: None)

    unknown = client.post(
        "/auth/login",
        json={"username": "unknown@example.com", "password": "WrongPass123!", "tenant_id": tenant_id},
    )
    wrong_password = client.post(
        "/auth/login",
        json={"username": email, "password": "WrongPass123!", "tenant_id": tenant_id},
    )
    assert unknown.status_code == wrong_password.status_code == 401
    assert unknown.get_json() == wrong_password.get_json() == {
        "error": "invalid_credentials",
        "message": "Invalid email or password.",
    }
    early_success = client.post(
        "/auth/login",
        json={"username": email, "password": "StrongPass123!", "tenant_id": tenant_id},
    )
    assert early_success.status_code == 429
    assert early_success.headers["Retry-After"] == str(early_success.get_json()["retry_after"])
    clock[0] += timedelta(seconds=int(early_success.get_json()["retry_after"]))

    success = client.post(
        "/auth/login",
        json={"username": email, "password": "StrongPass123!", "tenant_id": tenant_id, "device_id": "login-device"},
    )
    assert success.status_code == 200
    assert success.get_json()["user"]["id"] == user_id

    with SessionLocal() as session:
        assert session.query(UserSession).filter_by(user_id=user_id, tenant_id=tenant_id, active=True).first() is not None
        assert session.query(ActionAuditEntry).filter_by(action="login.failed").count() >= 2
        success_event = session.query(ActionAuditEntry).filter_by(
            action="login.succeeded",
            resource_id=user_id,
        ).one()
        assert success_event.actor_authentication_method == "password"

    missing = client.post("/auth/login", json={"tenant_id": tenant_id})
    assert missing.status_code == 401
    assert missing.get_json() == {"error": "invalid_credentials", "message": "Invalid email or password."}
    _clean(email, tenant_id)


@pytest.mark.parametrize(
    ("account_status", "expected_error"),
    [
        ("suspended", "account_suspended"),
        ("deactivated", "account_suspended"),
        ("disabled", "account_disabled"),
        ("deletion_pending", "account_disabled"),
        ("deleted", "account_disabled"),
    ],
)
def test_blocked_account_status_is_disclosed_only_after_valid_credentials(
    client,
    account_status,
    expected_error,
):
    email = f"blocked-{account_status}@example.com"
    tenant_id = f"blocked-{account_status}"
    _clean(email, tenant_id)
    user_id = _create_password_account(email, tenant_id, account_status)

    invalid_credentials = client.post(
        "/auth/login",
        json={"email": email, "password": "WrongPass123!", "tenant_id": tenant_id},
    )
    assert invalid_credentials.status_code == 401
    assert invalid_credentials.get_json() == {
        "error": "invalid_credentials",
        "message": "Invalid email or password.",
    }

    blocked_login = client.post(
        "/auth/login",
        json={"email": email, "password": "StrongPass123!", "tenant_id": tenant_id},
    )
    assert blocked_login.status_code == 403
    assert blocked_login.get_json()["error"] == expected_error
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).one()
        assert account.status == account_status
        assert session.query(UserSession).filter_by(user_id=account.id, active=True).count() == 0
        assert session.query(ActionAuditEntry).filter_by(
            action="login.failed",
            resource_id=account.id,
        ).count() >= 2
        session.query(PasswordCredential).filter_by(user_id=user_id, tenant_id=tenant_id).delete()
        session.commit()
    _clean(email, tenant_id)
