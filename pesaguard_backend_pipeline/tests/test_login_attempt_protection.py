from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from test_config import configure_test_database

configure_test_database()

import app_4_advanced_features as advanced_features
import rate_limiter as rate_limiter_module
from action_audit import ActionAuditEntry
from app_4_advanced_features import SessionLocal, app
from auth_rbac import AuthRBAC
from communications.models import CommunicationNotification
from models import (
    Organization,
    OrganizationMembership,
    PasswordCredential,
    UserAccount,
    UserIdentity,
    UserSession,
)
from rate_limiter import RateLimiter


@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


def _clean(email: str, tenant_id: str = "login-protect-tenant"):
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).first()
        if account is not None:
            session.query(UserSession).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
            session.query(PasswordCredential).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
            session.query(UserIdentity).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
            session.query(UserAccount).filter_by(id=account.id).delete(synchronize_session=False)
        session.commit()


def _create_login_account(
    email: str,
    tenant_id: str,
    *,
    username: str | None = None,
    roles: list[str] | None = None,
) -> str:
    user_id = f"user_{uuid4().hex}"
    now = datetime.now(UTC)
    account_roles = roles or ["operator"]
    with SessionLocal() as session:
        session.add(UserAccount(
            id=user_id,
            tenant_id=tenant_id,
            username=username or email,
            email=email,
            roles=account_roles,
            permissions=AuthRBAC._get_permissions_for_roles(account_roles),
            attributes={"email_verified": True, "onboarding_completed": True},
            status="active",
        ))
        session.add(PasswordCredential(
            credential_id=f"cred_{uuid4().hex}",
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


def test_per_account_lockout_and_admin_unlock(client, monkeypatch):
    monkeypatch.setenv("PESAGUARD_AUTH_RISK_POLICY", '{"privileged_operation_requires_mfa": false}')
    email = "login-protect-user@example.com"
    admin_email = "login-protect-admin@example.com"
    tenant_id = "login-protect-tenant"
    _clean(email, tenant_id)
    _clean(admin_email, tenant_id)
    user_id = _create_login_account(email, tenant_id, username="login-protect-user")
    admin_id = _create_login_account(
        admin_email,
        tenant_id,
        username="login-protect-admin",
        roles=["admin"],
    )
    with SessionLocal() as session:
        user = session.get(UserAccount, user_id)
        admin_user = session.get(UserAccount, admin_id)
        session.merge(Organization(
            id=f"org-{tenant_id}",
            tenant_id=tenant_id,
            name="Login Protection Tenant",
            slug="login-protection",
            status="active",
            settings={"activation": {"status": "ACTIVE", "activated_by_user_id": "test-platform-admin"}},
        ))
        user.attributes = {
            **(user.attributes or {}),
            "email_verified": True,
            "onboarding_completed": True,
            "organization_id": f"org-{tenant_id}",
        }
        admin_user.attributes = {
            **(admin_user.attributes or {}),
            "email_verified": True,
            "onboarding_completed": True,
            "organization_id": f"org-{tenant_id}",
        }
        session.merge(OrganizationMembership(
            id=f"membership-{tenant_id}-{admin_user.id}",
            tenant_id=tenant_id,
            organization_id=f"org-{tenant_id}",
            user_id=admin_user.id,
            role="owner",
            active=True,
        ))
        session.commit()
        admin_token = AuthRBAC.generate_token(
            admin_user.id,
            admin_user.username,
            tenant_id,
            ["admin"],
            email_verified=True,
            onboarding_completed=True,
        )

    clock = [datetime.now(UTC)]
    monkeypatch.setattr(advanced_features, "_now_utc", lambda: clock[0])
    failed_attempts = 0
    while failed_attempts < 5:
        resp = client.post(
            "/auth/login",
            json={"email": email, "password": "wrong-password", "tenant_id": tenant_id},
        )
        assert resp.status_code in {401, 423, 429}
        if resp.status_code == 423:
            break
        if resp.status_code == 429:
            clock[0] += timedelta(seconds=int(resp.get_json()["retry_after"]) + 1)
            continue
        failed_attempts += 1
        if resp.status_code == 401:
            clock[0] += timedelta(seconds=int(resp.headers.get("Retry-After", "1")))

    locked = resp if resp.status_code == 423 else client.post(
        "/auth/login",
        json={"email": email, "password": "wrong-password", "tenant_id": tenant_id},
    )
    assert locked.status_code == 423
    payload = locked.get_json()
    assert "locked_until" in payload or "retry_after" in payload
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

    stale_session_id = f"locked-session-{uuid4().hex[:12]}"
    with SessionLocal() as session:
        session.add(UserSession(
            id=stale_session_id,
            tenant_id=tenant_id,
            user_id=user.id,
            active=True,
            state="ACTIVE",
            issued_at=datetime.now(UTC),
            last_activity_at=datetime.now(UTC),
            session_metadata={},
        ))
        session.commit()
    revoked_sessions = []
    monkeypatch.setattr(
        AuthRBAC,
        "revoke_session_tokens",
        classmethod(
            lambda _cls, session_id, reason: revoked_sessions.append((session_id, reason))
        ),
    )

    missing_reason = client.post(
        "/auth/account/unlock",
        json={"user_id": user.id, "tenant_id": tenant_id},
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert missing_reason.status_code == 400
    assert missing_reason.get_json()["error"]["code"] == "reason_required"

    unlock = client.post(
        "/auth/account/unlock",
        json={"user_id": user.id, "tenant_id": tenant_id, "reason": "manual review complete"},
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert unlock.status_code == 200
    assert unlock.get_json()["data"]["email_status"] == "queued"
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        assert account.status == "active"
        assert account.attributes.get("lockout_count") is None
        assert account.authorization_version > 0
        assert session.get(UserSession, stale_session_id).active is False
        assert session.get(UserSession, stale_session_id).state == "REVOKED"
        unlock_notification = session.query(CommunicationNotification).filter_by(
            tenant_id=tenant_id,
            recipient=email,
            template_id="email.catalog.account_restored",
        ).order_by(CommunicationNotification.created_at.desc()).first()
        assert unlock_notification is not None
        assert unlock_notification.status == "queued"
        assert revoked_sessions == [(stale_session_id, "account unlocked")]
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

    monkeypatch.setattr(
        advanced_features,
        "_reserve_login_attempt",
        lambda *_args, **_kwargs: {"allowed": True, "unavailable": False, "retry_after": 0, "scope": None},
    )
    ok = client.post(
        "/auth/login",
        json={"email": email, "password": "StrongPass123!", "tenant_id": tenant_id},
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
    _create_login_account(email, tenant_id, username="progressive-lockout")

    first_failure = client.post(
        "/auth/login",
        json={"username": email, "password": "incorrect", "tenant_id": tenant_id},
    )
    assert first_failure.status_code == 423
    first_deadline = datetime.fromisoformat(first_failure.get_json()["locked_until"])
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        attrs = dict(account.attributes or {})
        attrs["locked_until"] = (datetime.now(UTC) - timedelta(seconds=1)).isoformat()
        account.attributes = attrs
        session.commit()

    second_failure = client.post(
        "/auth/login",
        json={"username": email, "password": "incorrect", "tenant_id": tenant_id},
    )
    assert second_failure.status_code == 423
    second_deadline = datetime.fromisoformat(second_failure.get_json()["locked_until"])
    assert (second_deadline - datetime.now(UTC)).total_seconds() > (
        first_deadline - datetime.now(UTC)
    ).total_seconds()

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        attrs = dict(account.attributes or {})
        attrs["locked_until"] = (datetime.now(UTC) - timedelta(seconds=1)).isoformat()
        account.attributes = attrs
        session.commit()
    success = client.post(
        "/auth/login",
        json={"username": email, "password": "StrongPass123!", "tenant_id": tenant_id},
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
        _create_login_account(email, tenant_id, username=email.split("@")[0])

    attempts = [
        client.post(
            "/auth/login",
            json={
                "email": email_a if index % 2 == 0 else email_b,
                "password": "wrong-password",
                "tenant_id": tenant_id,
                "device_id": "device-throttle-1",
            },
        )
        for index in range(6)
    ]

    throttled = [resp for resp in attempts if resp.status_code == 429]
    assert throttled
    assert throttled[0].get_json()["throttle_reason"] == "device"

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
    assert [response.status_code for response in attempts] == [401, 401, 429]
    assert attempts[-1].get_json()["throttle_reason"] == "account"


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
    assert [response.status_code for response in attempts] == [401, 401, 429]
    assert attempts[-1].get_json()["throttle_reason"] == "ip"


def test_credential_stuffing_attempts_are_audited_and_rate_limited(client, monkeypatch):
    tenant_id = f"credential-stuffing-{uuid4().hex}"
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
    import rate_limiter

    monkeypatch.setattr(advanced_features, "_is_production_environment", lambda: True)
    monkeypatch.setattr(advanced_features, "ENABLE_REDIS_RATE_LIMITING", False)
    monkeypatch.setattr(rate_limiter, "ENABLE_REDIS_RATE_LIMITING", False)
    monkeypatch.setattr(rate_limiter, "_redis_limiter", None)
    response = client.post(
        "/auth/login",
        json={"username": "unknown@example.com", "password": "wrong-password", "tenant_id": "prod-tenant"},
    )
    assert response.status_code == 503
    assert response.get_json()["error"] == "rate_limiter_unavailable"

def test_login_attempt_budget_applies_before_password_and_challenge(client, monkeypatch):
    tenant_id = f"preauth-budget-{uuid4().hex}"
    identifier = f"preauth-budget-{uuid4().hex}@example.com"
    ip_address = "198.51.100.88"
    device_id = f"preauth-device-{uuid4().hex}"
    for limiter in advanced_features._LOGIN_PROTECTION_LIMITERS.values():
        monkeypatch.setattr(limiter, "fail_closed", False)
        monkeypatch.setattr(limiter, "_redis", None)
    monkeypatch.setenv("PESAGUARD_LOGIN_ACCOUNT_RATE_LIMIT", "5")
    monkeypatch.setenv("PESAGUARD_LOGIN_IP_RATE_LIMIT", "100")
    monkeypatch.setenv("PESAGUARD_LOGIN_DEVICE_RATE_LIMIT", "100")

    outcomes = [
        advanced_features._reserve_login_attempt(
            tenant_id=tenant_id,
            identifier=identifier,
            user_id=None,
            ip_address=ip_address,
            device_id=device_id,
        )
        for _ in range(6)
    ]
    assert [item["allowed"] for item in outcomes] == [True, True, True, True, True, False]
    assert outcomes[-1]["scope"] == "account"
    assert outcomes[-1]["retry_after"] >= 1


def test_new_login_alert_requires_new_device_or_location():
    assert advanced_features._should_send_new_login_alert({
        "signals": {"new_device": True, "new_location": False},
    })
    assert advanced_features._should_send_new_login_alert({
        "signals": {"new_device": False, "new_location": True},
    })
    assert not advanced_features._should_send_new_login_alert({
        "signals": {"new_device": False, "new_location": False},
    })
    assert not advanced_features._should_send_new_login_alert({})

