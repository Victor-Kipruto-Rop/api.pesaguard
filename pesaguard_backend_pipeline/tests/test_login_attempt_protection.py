import uuid
from unittest.mock import patch

import pytest
from datetime import datetime, timedelta, timezone

from test_config import (
    configure_test_database,
    patch_distributed_auth_rate_limiter,
    post_public_registration,
)

configure_test_database()

import app_4_advanced_features as advanced_features
from app_4_advanced_features import SessionLocal, app
from auth_rbac import AuthRBAC
from action_audit import ActionAuditEntry
from models import UserAccount, UserIdentity, UserSession
import rate_limiter as rate_limiter_module
from rate_limiter import RateLimiter


@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


@pytest.fixture(autouse=True)
def distributed_auth_rate_limiter(monkeypatch):
    patch_distributed_auth_rate_limiter(monkeypatch)


def _clean(email: str, tenant_id: str = "login-protect-tenant"):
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


def test_per_account_lockout_and_admin_unlock(client, monkeypatch):
    monkeypatch.setenv("PESAGUARD_AUTH_RISK_POLICY", '{"privileged_operation_requires_mfa": false}')
    monkeypatch.setenv("PESAGUARD_LOGIN_ACCOUNT_RATE_LIMIT", "100")
    monkeypatch.setenv("PESAGUARD_LOGIN_IP_RATE_LIMIT", "100")
    monkeypatch.setenv("PESAGUARD_LOGIN_DEVICE_RATE_LIMIT", "100")
    email = "login-protect-user@example.com"
    admin_email = "login-protect-admin@example.com"
    tenant_id = "login-protect-tenant"
    _clean(email, tenant_id)
    _clean(admin_email, tenant_id)
    with patch.object(advanced_features, "_registration_tenant_id", return_value=tenant_id):
        registration = post_public_registration(
            client,
            app,
            {"username": "login-protect-user", "email": email, "password": "StrongPass123!", "tenant_id": tenant_id},
        )
    assert registration.status_code == 201
    with patch.object(advanced_features, "_registration_tenant_id", return_value=tenant_id):
        admin_registration = post_public_registration(
            client,
            app,
            {"username": "login-protect-admin", "email": admin_email, "password": "StrongPass123!", "tenant_id": tenant_id, "roles": ["admin"]},
        )
    assert admin_registration.status_code == 201
    verify = client.post(
        "/auth/verify-email",
        json={"email": email, "token": registration.get_json()["verification_token"], "tenant_id": tenant_id},
    )
    assert verify.status_code == 200
    admin_verify = client.post(
        "/auth/verify-email",
        json={"email": admin_email, "token": admin_registration.get_json()["verification_token"], "tenant_id": tenant_id},
    )
    assert admin_verify.status_code == 200
    with SessionLocal() as session:
        user = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        admin_user = session.query(UserAccount).filter_by(email=admin_email, tenant_id=tenant_id).one()
        admin_token = AuthRBAC.generate_token(admin_user.id, admin_user.username, tenant_id, ["admin"])

    clock = [datetime.now(timezone.utc)]
    monkeypatch.setattr(advanced_features, "_now_utc", lambda: clock[0])
    for _ in range(20):
        resp = client.post(
            "/auth/login",
            json={"username": "login-protect-user", "password": "wrong-password", "tenant_id": tenant_id},
        )
        assert resp.status_code == 401
        assert resp.get_json()["error"] == "invalid_credentials"
        clock[0] += timedelta(seconds=60)
        with SessionLocal() as session:
            account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
            if account.status == "locked":
                break

    assert resp.get_json()["message"] == "Invalid email or password. Please try again or reset your password."
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        assert account.status == "locked"
        assert account.attributes["lockout_count"] == 1

    visible = client.get(
        f"/auth/account/lockouts?tenant_id={tenant_id}",
        headers={"Authorization": "Bearer " + admin_token},
    )
    assert visible.status_code == 200, visible.get_data(as_text=True)
    assert any(item["user_id"] == user.id for item in visible.get_json()["items"])

    unlock = client.post(
        "/auth/account/unlock",
        json={"user_id": user.id, "tenant_id": tenant_id, "reason": "manual review complete"},
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert unlock.status_code == 200
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        assert account.status == "active"
        assert account.attributes.get("lockout_count") is None
        unlock_event = session.query(ActionAuditEntry).filter_by(
            tenant_id=tenant_id,
            action="login.account_unlocked",
            resource_id=user.id,
            actor=admin_user.id,
        ).first()
        assert unlock_event is not None
        assert session.query(ActionAuditEntry).filter_by(
            tenant_id=tenant_id,
            action="login.brute_force_detected",
            resource_id=user.id,
        ).first() is not None

    ok = _login_and_verify_email_otp(
        client,
        {"username": "login-protect-user", "password": "StrongPass123!", "tenant_id": tenant_id},
    )
    assert ok.status_code == 200

    _clean(email, tenant_id)
    _clean(admin_email, tenant_id)


def test_account_lockout_progresses_and_automatically_unlocks(client, monkeypatch):
    tenant_id = "progressive-lockout-tenant"
    email = "progressive-lockout@example.com"
    monkeypatch.setenv("PESAGUARD_LOGIN_FAILURE_LIMIT", "1")
    monkeypatch.setenv("PESAGUARD_ACCOUNT_LOCKOUT_MINUTES", "1")
    monkeypatch.setenv("PESAGUARD_ACCOUNT_LOCKOUT_MAX_MINUTES", "2")
    monkeypatch.setenv("PESAGUARD_LOGIN_ACCOUNT_RATE_LIMIT", "100")
    monkeypatch.setenv("PESAGUARD_LOGIN_IP_RATE_LIMIT", "100")
    monkeypatch.setenv("PESAGUARD_LOGIN_DEVICE_RATE_LIMIT", "100")
    _clean(email, tenant_id)
    registration = post_public_registration(
        client,
        app,
        {"username": "progressive-lockout", "email": email, "password": "StrongPass123!", "tenant_id": tenant_id},
    )
    assert registration.status_code == 201
    tenant_id = registration.get_json()["user"]["tenant_id"]
    assert client.post(
        "/auth/verify-email",
        json={"email": email, "token": registration.get_json()["verification_token"], "tenant_id": tenant_id},
    ).status_code == 200

    first_failure = client.post(
        "/auth/login",
        json={"username": email, "password": "incorrect", "tenant_id": tenant_id},
    )
    assert first_failure.status_code == 401
    assert first_failure.get_json()["message"] == "Invalid email or password. Please try again or reset your password."
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        attrs = dict(account.attributes or {})
        first_deadline = datetime.fromisoformat(attrs["locked_until"])
        attrs["locked_until"] = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
        account.attributes = attrs
        session.commit()

    second_failure = client.post(
        "/auth/login",
        json={"username": email, "password": "incorrect", "tenant_id": tenant_id},
    )
    assert second_failure.status_code == 401
    assert second_failure.get_json()["message"] == "Invalid email or password. Please try again or reset your password."
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        second_deadline = datetime.fromisoformat(account.attributes["locked_until"])
    assert (second_deadline - datetime.now(timezone.utc)).total_seconds() > (
        first_deadline - datetime.now(timezone.utc)
    ).total_seconds()

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        attrs = dict(account.attributes or {})
        attrs["locked_until"] = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
        account.attributes = attrs
        session.commit()
    success = _login_and_verify_email_otp(
        client,
        {"username": email, "password": "StrongPass123!", "tenant_id": tenant_id},
    )
    assert success.status_code == 200
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        assert account.status == "active"
        assert account.attributes["failed_login_count"] == 0
        assert "locked_until" not in account.attributes
    _clean(email, tenant_id)


def test_per_ip_and_device_throttling(client, monkeypatch):
    tenant_id = "throttle-tenant"
    email_a = "throttle-user-a@example.com"
    email_b = "throttle-user-b@example.com"
    monkeypatch.setenv("PESAGUARD_LOGIN_DEVICE_RATE_LIMIT", "1")
    monkeypatch.setenv("PESAGUARD_LOGIN_IP_RATE_LIMIT", "100")
    monkeypatch.setenv("PESAGUARD_LOGIN_ACCOUNT_RATE_LIMIT", "100")
    _clean(email_a, tenant_id)
    _clean(email_b, tenant_id)

    for email in (email_a, email_b):
        with patch.object(advanced_features, "_registration_tenant_id", return_value=tenant_id):
            registration = post_public_registration(
                client,
                app,
                {"username": email.split("@")[0], "email": email, "password": "StrongPass123!", "tenant_id": tenant_id},
            )
        assert registration.status_code == 201
        verify = client.post(
            "/auth/verify-email",
            json={"email": email, "token": registration.get_json()["verification_token"], "tenant_id": tenant_id},
        )
        assert verify.status_code == 200

    attempts = [
        client.post(
            "/auth/login",
            json={"username": f"throttle-user-{chr(97 + (index % 2))}", "password": "wrong-password", "tenant_id": tenant_id, "device_id": "device-throttle-1"},
        )
        for index in range(6)
    ]

    throttled = [resp for resp in attempts if resp.status_code == 429]
    assert not throttled
    with SessionLocal() as session:
        reasons = [
            entry.details.get("reason")
            for entry in session.query(ActionAuditEntry).filter_by(tenant_id=tenant_id, action="login.failed")
        ]
    assert "rate_limited:device" in reasons

    _clean(email_a, tenant_id)
    _clean(email_b, tenant_id)


def test_unknown_account_attempts_are_limited_across_changing_ips_and_devices(client, monkeypatch):
    tenant_id = "unknown-account-throttle-tenant"
    monkeypatch.setenv("PESAGUARD_LOGIN_ACCOUNT_RATE_LIMIT", "2")
    monkeypatch.setenv("PESAGUARD_LOGIN_IP_RATE_LIMIT", "100")
    monkeypatch.setenv("PESAGUARD_LOGIN_DEVICE_RATE_LIMIT", "100")
    attempts = []
    for index in range(3):
        attempts.append(client.post(
            "/auth/login",
            json={
                "username": "missing-account@example.com",
                "password": "wrong-password",
                "tenant_id": tenant_id,
                "device_id": f"device-{index}",
            },
            environ_base={"REMOTE_ADDR": f"192.0.2.{index + 1}"},
        ))
    assert [response.status_code for response in attempts] == [401, 401, 401]
    assert attempts[-1].get_json()["message"] == "Invalid email or password. Please try again or reset your password."
    with SessionLocal() as session:
        reasons = [
            entry.details.get("reason")
            for entry in session.query(ActionAuditEntry).filter_by(tenant_id=tenant_id, action="login.failed")
        ]
    assert "rate_limited:account" in reasons


def test_ip_throttle_limits_attempts_spread_across_unknown_accounts(client, monkeypatch):
    tenant_id = "ip-throttle-tenant"
    monkeypatch.setenv("PESAGUARD_LOGIN_ACCOUNT_RATE_LIMIT", "100")
    monkeypatch.setenv("PESAGUARD_LOGIN_IP_RATE_LIMIT", "2")
    monkeypatch.setenv("PESAGUARD_LOGIN_DEVICE_RATE_LIMIT", "100")
    attempts = []
    for index in range(3):
        attempts.append(client.post(
            "/auth/login",
            json={
                "username": f"ip-spray-{index}@example.com",
                "password": "wrong-password",
                "tenant_id": tenant_id,
                "device_id": f"distinct-device-{index}",
            },
            environ_base={"REMOTE_ADDR": "192.0.2.210"},
        ))
    assert [response.status_code for response in attempts] == [401, 401, 401]
    assert attempts[-1].get_json()["message"] == "Invalid email or password. Please try again or reset your password."
    with SessionLocal() as session:
        reasons = [
            entry.details.get("reason")
            for entry in session.query(ActionAuditEntry).filter_by(tenant_id=tenant_id, action="login.failed")
        ]
    assert "rate_limited:ip" in reasons


def test_credential_stuffing_attempts_are_audited_and_rate_limited(client, monkeypatch):
    tenant_id = f"credential-stuffing-tenant-{uuid.uuid4().hex[:8]}"
    monkeypatch.setenv("PESAGUARD_LOGIN_ACCOUNT_RATE_LIMIT", "100")
    monkeypatch.setenv("PESAGUARD_LOGIN_IP_RATE_LIMIT", "100")
    monkeypatch.setenv("PESAGUARD_LOGIN_DEVICE_RATE_LIMIT", "100")
    monkeypatch.delenv("PESAGUARD_LOGIN_STUFFING_ACCOUNT_THRESHOLD", raising=False)
    monkeypatch.setenv("PESAGUARD_LOGIN_DETECTION_WINDOW_SECONDS", "600")

    for index in range(5):
        response = client.post(
            "/auth/login",
            json={
                "username": f"stuffed-account-{index}@example.com",
                "password": "wrong-password",
                "tenant_id": tenant_id,
                "device_id": "shared-device",
            },
            environ_base={"REMOTE_ADDR": "192.0.2.200"},
        )
        assert response.status_code == 401

    with SessionLocal() as session:
        event = session.query(ActionAuditEntry).filter_by(
            tenant_id=tenant_id,
            action="login.credential_stuffing_detected",
        ).first()
        assert event is not None
        assert event.details["reason"] == "multiple_identifiers_from_shared_source"


def test_rate_limiter_distinct_tracking_expires_and_can_reset(monkeypatch):
    import rate_limiter

    monkeypatch.setattr(rate_limiter, "ENABLE_REDIS_RATE_LIMITING", False)
    now = [100.0]
    monkeypatch.setattr("rate_limiter.time.time", lambda: now[0])
    limiter = RateLimiter(default_max_per_minute=2)
    assert limiter.record_distinct("device", "login", "account-a", 60) == 1
    assert limiter.record_distinct("device", "login", "account-b", 60) == 2
    now[0] += 61
    assert limiter.record_distinct("device", "login", "account-c", 60) == 1
    limiter.reset("device", "bucket")
    allowed, _ = limiter.is_allowed("device", "bucket")
    assert allowed


def test_login_limiter_uses_shared_distributed_backend(monkeypatch):
    class SharedBackend:
        def __init__(self):
            self.values = {}
            self.resets = set()

        def record_distinct(self, client_id, endpoint, value, _window_seconds):
            key = (client_id, endpoint)
            self.values.setdefault(key, set()).add(value)
            return len(self.values[key])

        def is_allowed(self, client_id, endpoint, max_per_minute, tokens_required=1):
            return True, {"remaining": max_per_minute - tokens_required, "limit": max_per_minute}

        def reset(self, client_id, endpoint):
            self.resets.add((client_id, endpoint))

    backend = SharedBackend()
    monkeypatch.setattr(rate_limiter_module, "ENABLE_REDIS_RATE_LIMITING", True)
    first = RateLimiter(default_max_per_minute=10, fail_closed=True)
    second = RateLimiter(default_max_per_minute=10, fail_closed=True)
    first._redis = backend
    second._redis = backend

    assert first.record_distinct("ip-key", "identifiers", "account-a", 600) == 1
    assert second.record_distinct("ip-key", "identifiers", "account-b", 600) == 2
    allowed, status = second.is_allowed("account-key", "login:account")
    assert allowed and status["limit"] == 10
    second.reset("account-key", "login:account")
    assert ("account-key", "login:account") in backend.resets


def test_production_login_fails_closed_without_distributed_rate_limiter(client, monkeypatch):
    monkeypatch.setattr(advanced_features, "_is_production_environment", lambda: True)
    monkeypatch.setattr(advanced_features, "ENABLE_REDIS_RATE_LIMITING", False)
    response = client.post(
        "/auth/login",
        json={"username": "unknown@example.com", "password": "wrong-password", "tenant_id": "prod-tenant"},
    )
    assert response.status_code == 503
    assert response.get_json()["error"] == "rate_limiter_unavailable"
