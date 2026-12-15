from datetime import datetime, timedelta, timezone

import jwt
import pytest

from test_config import configure_test_database

configure_test_database()

from app_4_advanced_features import SessionLocal, app
from auth_rbac import AuthRBAC, session_policy_for_roles, session_timing_for_record
from models import UserAccount, UserIdentity, UserSession


@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


def _clean(email: str, tenant_id: str = "session-tenant"):
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).first()
        if account is not None:
            session.query(UserSession).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
            session.query(UserIdentity).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
            session.query(UserAccount).filter_by(id=account.id).delete(synchronize_session=False)
        session.commit()


def test_session_policy_never_extends_for_trusted_devices(monkeypatch):
    monkeypatch.setenv("PESAGUARD_SESSION_STANDARD_IDLE_TIMEOUT_MINUTES", "60")
    monkeypatch.setenv("PESAGUARD_SESSION_ADMIN_ABSOLUTE_TIMEOUT_HOURS", "24")
    monkeypatch.setenv("PESAGUARD_SESSION_TRUSTED_IDLE_TIMEOUT_HOURS", "504")
    standard = session_policy_for_roles(["viewer"])
    administrator = session_policy_for_roles(["Workspace Owner"])
    assert standard == {
        "session_type": "standard", "idle_timeout_seconds": 30 * 60, "absolute_lifetime_seconds": 12 * 60 * 60,
    }
    assert administrator == {
        "session_type": "administrator", "idle_timeout_seconds": 15 * 60, "absolute_lifetime_seconds": 8 * 60 * 60,
    }
    assert session_policy_for_roles(["viewer"], trusted_device=True) == standard
    assert session_policy_for_roles(["Workspace Owner"], trusted_device=True) == administrator
    assert session_policy_for_roles(["platform-admin"], trusted_device=True) == administrator


def test_legacy_trusted_session_is_clamped_to_current_role_and_original_issue_time():
    started = datetime(2026, 12, 16, 8, tzinfo=timezone.utc)
    touched = started + timedelta(hours=3)
    _, idle, absolute = session_timing_for_record(
        issued_at=started, last_activity_at=touched,
        expires_at=started + timedelta(days=7), absolute_expires_at=started + timedelta(days=30),
        metadata='{"session_policy":{"session_type":"trusted_device","idle_timeout_seconds":604800,"absolute_lifetime_seconds":2592000}}',
        roles='["platform-admin"]',
    )
    assert idle == touched + timedelta(minutes=15)
    assert absolute == started + timedelta(hours=8)


def test_session_creation_renewal_device_logout_and_global_logout(client):
    email = "session-user@example.com"
    tenant_id = "session-tenant"
    _clean(email, tenant_id)

    registration = client.post(
        "/auth/register",
        json={"username": "session-user", "email": email, "password": "StrongPass123!", "tenant_id": tenant_id},
    ).get_json()
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        account.attributes = {**(account.attributes or {}), "organization_id": "organization-session-a"}
        session.commit()
    verified = client.post(
        "/auth/verify-email",
        json={"email": email, "token": registration["verification_token"], "tenant_id": tenant_id, "device_id": "device-a"},
    )
    assert verified.status_code == 200
    first = verified.get_json()
    first_headers = {"Authorization": f"Bearer {first['access_token']}"}
    assert len(first["session_id"].removeprefix("sess_")) >= 40
    assert "refresh_token" not in first
    assert first["session_idle_timeout_seconds"] == 30 * 60
    assert datetime.fromisoformat(first["session_idle_expires_at"]) < datetime.fromisoformat(first["session_absolute_expires_at"])

    with SessionLocal() as session:
        first_record = session.get(UserSession, first["session_id"])
        assert first_record.state == "ACTIVE"
        assert first_record.device_id == "device-a"
        assert first_record.authentication_method == "email_verification"
        assert first_record.absolute_expires_at is not None
        assert first_record.last_activity_at is not None
        assert first_record.expires_at <= first_record.absolute_expires_at
        assert first_record.session_metadata["roles"]
        assert first_record.session_metadata["permissions"]
        assert first_record.session_metadata["session_policy"]["idle_timeout_seconds"] == 30 * 60
        assert first_record.organization_id == "organization-session-a"
        account = session.get(UserAccount, first_record.user_id)
        cross_organization_token = AuthRBAC.generate_token(
            user_id=account.id,
            username=account.username,
            tenant_id=account.tenant_id,
            roles=list(account.roles or ["operator"]),
            session_id=first["session_id"],
            organization_id="organization-session-b",
            email_verified=True,
            onboarding_completed=False,
        )
        assert AuthRBAC.verify_token(cross_organization_token) is None

    with SessionLocal() as session:
        first_record = session.get(UserSession, first["session_id"])
        last_activity_before_read = datetime.now(timezone.utc) - timedelta(minutes=5)
        first_record.last_activity_at = last_activity_before_read
        first_record.expires_at = datetime.now(timezone.utc) + timedelta(minutes=25)
        session.commit()

    assert client.get("/auth/verify", headers=first_headers).status_code == 200
    with SessionLocal() as session:
        first_record = session.get(UserSession, first["session_id"])
        assert first_record.last_activity_at.replace(tzinfo=None) == last_activity_before_read.replace(tzinfo=None)

    cookie_headers = {"Origin": "https://app.pesaguard.co.ke"}
    assert client.post(
        f"/auth/sessions/{first['session_id']}/renew",
        headers=cookie_headers,
        json={"activity": "user_interaction"},
    ).status_code == 200
    assert client.post(
        f"/auth/sessions/{first['session_id']}/renew",
        headers={"Origin": "https://untrusted.example"},
        json={"activity": "user_interaction"},
    ).status_code == 403

    assert client.post(
        f"/auth/sessions/{first['session_id']}/renew", headers=first_headers, json={},
    ).status_code == 400
    renewed = client.post(
        f"/auth/sessions/{first['session_id']}/renew", headers=first_headers, json={"activity": "user_interaction"},
    )
    assert renewed.status_code == 200
    assert renewed.get_json()["data"]["session_absolute_expires_at"] == first["session_absolute_expires_at"]
    with SessionLocal() as session:
        first_record = session.get(UserSession, first["session_id"])
        assert first_record.last_activity_at.replace(tzinfo=None) > last_activity_before_read.replace(tzinfo=None)
        assert first_record.expires_at.replace(tzinfo=None) <= first_record.absolute_expires_at.replace(tzinfo=None)
    listed = client.get("/auth/sessions", headers=first_headers)
    assert listed.status_code == 200
    assert listed.get_json()["sessions"][0]["state"] == "ACTIVE"

    second_response = client.post(
        "/auth/login",
        json={"username": email, "password": "StrongPass123!", "tenant_id": tenant_id, "device_id": "device-b"},
    )
    second = second_response.get_json()
    assert "refresh_token" not in second
    assert second["session_id"] != first["session_id"]
    assert len(second["session_id"].removeprefix("sess_")) >= 40
    assert second_response.headers.getlist("Set-Cookie")
    second_headers = {"Authorization": f"Bearer {second['access_token']}"}
    assert client.post(
        f"/auth/sessions/{first['session_id']}/renew", headers=second_headers, json={"activity": "user_interaction"},
    ).status_code == 404
    assert client.post(f"/auth/sessions/{second['session_id']}/revoke", headers=second_headers, json={}).status_code == 200
    assert client.get("/auth/verify", headers=second_headers).status_code == 401
    assert client.get("/auth/verify", headers=first_headers).status_code == 200

    third = client.post(
        "/auth/login",
        json={"username": email, "password": "StrongPass123!", "tenant_id": tenant_id, "device_id": "device-c"},
    ).get_json()
    third_headers = {"Authorization": f"Bearer {third['access_token']}"}
    assert client.post("/auth/logout-all", headers=first_headers, json={}).status_code == 200
    assert client.get("/auth/verify", headers=first_headers).status_code == 401
    assert client.get("/auth/verify", headers=third_headers).status_code == 401

    _clean(email, tenant_id)


def test_refresh_token_lifetime_is_capped_by_role_and_session_absolute_expiry(client):
    email = "session-refresh-policy@example.com"
    tenant_id = "session-refresh-policy-tenant"
    _clean(email, tenant_id)
    registration = client.post(
        "/auth/register",
        json={"username": "session-refresh-policy", "email": email, "password": "StrongPass123!", "tenant_id": tenant_id},
    ).get_json()
    verified = client.post(
        "/auth/verify-email",
        json={"email": email, "token": registration["verification_token"], "tenant_id": tenant_id, "device_id": "device-policy"},
    )
    assert verified.status_code == 200
    first = verified.get_json()
    session_id = first["session_id"]
    refreshed = client.post("/auth/refresh", json={})
    assert refreshed.status_code == 200
    assert refreshed.get_json()["session_idle_expires_at"] == first["session_idle_expires_at"]
    assert refreshed.get_json()["session_absolute_expires_at"] == first["session_absolute_expires_at"]

    refresh_cookie = client.get_cookie("pesaguard_refresh_token")
    assert refresh_cookie is not None
    initial_claims = jwt.decode(
        refresh_cookie.value,
        options={"verify_signature": False, "verify_exp": False},
    )
    assert 12 * 60 * 60 - 3 <= initial_claims["exp"] - initial_claims["iat"] <= 12 * 60 * 60

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        absolute_expiry = datetime.now(timezone.utc) + timedelta(hours=1)
        session_record = session.get(UserSession, session_id)
        session_record.absolute_expires_at = absolute_expiry
        session.commit()
        account_id = account.id
        username = account.username
        roles = list(account.roles or ["operator"])

    capped_token = AuthRBAC.generate_refresh_token(
        user_id=account_id,
        username=username,
        tenant_id=tenant_id,
        roles=roles,
        session_id=session_id,
        device_id="device-policy",
    )
    capped_claims = jwt.decode(
        capped_token,
        options={"verify_signature": False, "verify_exp": False},
    )
    assert capped_claims["exp"] <= int(absolute_expiry.timestamp())
    _clean(email, tenant_id)


def test_idle_expiry_marks_session_expired_and_rejects_access(client):
    email = "session-idle-expiry@example.com"
    tenant_id = "session-idle-expiry-tenant"
    _clean(email, tenant_id)
    registration = client.post(
        "/auth/register",
        json={"username": "session-idle-expiry", "email": email, "password": "StrongPass123!", "tenant_id": tenant_id},
    ).get_json()
    verified = client.post(
        "/auth/verify-email",
        json={"email": email, "token": registration["verification_token"], "tenant_id": tenant_id, "device_id": "device-expiry"},
    )
    assert verified.status_code == 200
    result = verified.get_json()
    with SessionLocal() as session:
        record = session.get(UserSession, result["session_id"])
        record.last_activity_at = datetime.now(timezone.utc) - timedelta(minutes=31)
        record.expires_at = datetime.now(timezone.utc) + timedelta(days=7)
        record.absolute_expires_at = datetime.now(timezone.utc) + timedelta(days=30)
        record.session_metadata = {**record.session_metadata, "session_policy": {
            "session_type": "trusted_device", "idle_timeout_seconds": 7 * 86400,
            "absolute_lifetime_seconds": 30 * 86400,
        }}
        session.commit()

    response = client.get(
        "/auth/verify",
        headers={"Authorization": f"Bearer {result['access_token']}"},
    )
    assert response.status_code == 401
    with SessionLocal() as session:
        record = session.get(UserSession, result["session_id"])
        assert record.active is False
        assert record.state == "EXPIRED"
    _clean(email, tenant_id)
