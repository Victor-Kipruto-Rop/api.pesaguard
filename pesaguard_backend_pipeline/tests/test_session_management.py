from datetime import datetime, timedelta, timezone
import uuid

import jwt
import pytest

from test_config import configure_test_database

configure_test_database()

from app_4_advanced_features import SessionLocal, app
from auth_rbac import AuthRBAC, RefreshTokenRecord, session_policy_for_roles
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
            session.query(RefreshTokenRecord).filter_by(
                user_id=account.id,
                tenant_id=tenant_id,
            ).delete(synchronize_session=False)
            session.query(UserSession).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
            session.query(UserIdentity).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
            session.query(UserAccount).filter_by(id=account.id).delete(synchronize_session=False)
        session.commit()


def test_session_policy_uses_role_based_limits_and_trusted_device_caps():
    standard = session_policy_for_roles(["accountant"])
    administrator = session_policy_for_roles(["Workspace Owner"])
    trusted = session_policy_for_roles(["viewer"], trusted_device=True)

    assert standard["session_type"] == "standard"
    assert standard["idle_timeout_seconds"] == 30 * 60
    assert standard["absolute_lifetime_seconds"] == 12 * 60 * 60
    assert administrator["session_type"] == "administrator"
    assert administrator["idle_timeout_seconds"] == 15 * 60
    assert administrator["absolute_lifetime_seconds"] == 8 * 60 * 60
    assert trusted["session_type"] == "trusted_device"
    assert trusted["idle_timeout_seconds"] == 7 * 24 * 60 * 60
    assert trusted["absolute_lifetime_seconds"] == 30 * 24 * 60 * 60


def test_session_creation_renewal_device_logout_and_global_logout(client):
    email = f"session-user-{uuid.uuid4().hex}@example.com"

    registration_response = client.post(
        "/auth/register",
        json={
            "username": "session-user",
            "email": email,
            "password": "StrongPass123!",
            "terms_accepted": True,
        },
    )
    assert registration_response.status_code == 201, registration_response.get_data(as_text=True)
    registration = registration_response.get_json()
    tenant_id = registration["user"]["tenant_id"]
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        account.roles = ["analyst"]
        account.attributes = {**(account.attributes or {}), "organization_id": "organization-session-a"}
        session.commit()
    verified = client.post(
        "/auth/verify-email",
        json={"email": email, "token": registration["verification_token"], "tenant_id": tenant_id, "device_id": "device-a"},
    )
    assert verified.status_code == 200
    first = verified.get_json()
    first_refresh_token = client.get_cookie("pesaguard_refresh_token").value
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        assert account.status == "active"
    first_headers = {"Authorization": f"Bearer {first['access_token']}"}
    assert len(first["session_id"].removeprefix("sess_")) >= 40
    assert "refresh_token" not in first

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
        json={},
    ).status_code == 200
    assert client.post(
        f"/auth/sessions/{first['session_id']}/renew",
        headers={"Origin": "https://untrusted.example"},
        json={},
    ).status_code == 403

    renewed = client.post(f"/auth/sessions/{first['session_id']}/renew", headers=first_headers, json={})
    assert renewed.status_code == 200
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
    second_refresh_token = client.get_cookie("pesaguard_refresh_token").value
    assert "refresh_token" not in second
    assert second["session_id"] != first["session_id"]
    assert len(second["session_id"].removeprefix("sess_")) >= 40
    assert second_response.headers.getlist("Set-Cookie")
    second_headers = {"Authorization": f"Bearer {second['access_token']}"}
    assert client.post(f"/auth/sessions/{second['session_id']}/revoke", headers=second_headers, json={}).status_code == 200
    assert client.get("/auth/verify", headers=second_headers).status_code == 401
    assert AuthRBAC.verify_refresh_token(second_refresh_token) is None
    assert client.get("/auth/verify", headers=first_headers).status_code == 200

    third_response = client.post(
        "/auth/login",
        json={"username": email, "password": "StrongPass123!", "tenant_id": tenant_id, "device_id": "device-c"},
    )
    third = third_response.get_json()
    third_refresh_token = client.get_cookie("pesaguard_refresh_token").value
    third_headers = {"Authorization": f"Bearer {third['access_token']}"}
    assert client.post("/auth/logout-all", headers=first_headers, json={}).status_code == 200
    assert client.get("/auth/verify", headers=first_headers).status_code == 401
    assert client.get("/auth/verify", headers=third_headers).status_code == 401
    assert AuthRBAC.verify_refresh_token(first_refresh_token) is None
    assert AuthRBAC.verify_refresh_token(third_refresh_token) is None

    fourth_response = client.post(
        "/auth/login",
        json={"username": email, "password": "StrongPass123!", "tenant_id": tenant_id, "device_id": "device-d"},
    )
    fourth = fourth_response.get_json()
    fourth_refresh_token = client.get_cookie("pesaguard_refresh_token").value
    fourth_headers = {"Authorization": f"Bearer {fourth['access_token']}"}
    logout = client.post(
        "/auth/logout",
        headers=fourth_headers,
        json={"session_id": fourth["session_id"]},
    )
    assert logout.status_code == 200
    assert AuthRBAC.verify_refresh_token(fourth_refresh_token) is None
    assert client.get("/auth/verify", headers=fourth_headers).status_code == 401

    _clean(email, tenant_id)


def test_refresh_token_lifetime_is_capped_by_role_and_session_absolute_expiry(client):
    email = f"session-refresh-policy-{uuid.uuid4().hex}@example.com"
    registration_response = client.post(
        "/auth/register",
        json={
            "username": "session-refresh-policy",
            "email": email,
            "password": "StrongPass123!",
            "terms_accepted": True,
        },
    )
    assert registration_response.status_code == 201, registration_response.get_data(as_text=True)
    registration = registration_response.get_json()
    tenant_id = registration["user"]["tenant_id"]
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        account.roles = ["analyst"]
        session.commit()
    verified = client.post(
        "/auth/verify-email",
        json={"email": email, "token": registration["verification_token"], "tenant_id": tenant_id, "device_id": "device-policy"},
    )
    assert verified.status_code == 200
    session_id = verified.get_json()["session_id"]

    refresh_cookie = client.get_cookie("pesaguard_refresh_token")
    assert refresh_cookie is not None
    initial_claims = jwt.decode(
        refresh_cookie.value,
        options={"verify_signature": False, "verify_exp": False},
    )
    assert initial_claims["exp"] - initial_claims["iat"] == 12 * 60 * 60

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


def test_refresh_counts_as_activity_without_extending_absolute_expiry(client):
    email = f"session-refresh-activity-{uuid.uuid4().hex}@example.com"
    registration_response = client.post(
        "/auth/register",
        json={
            "username": "session-refresh-activity",
            "email": email,
            "password": "StrongPass123!",
            "terms_accepted": True,
        },
    )
    assert registration_response.status_code == 201, registration_response.get_data(as_text=True)
    registration = registration_response.get_json()
    tenant_id = registration["user"]["tenant_id"]
    verified = client.post(
        "/auth/verify-email",
        json={"email": email, "token": registration["verification_token"], "tenant_id": tenant_id, "device_id": "device-refresh-activity"},
    )
    assert verified.status_code == 200
    session_id = verified.get_json()["session_id"]
    prior_activity = datetime.now(timezone.utc) - timedelta(minutes=5)
    with SessionLocal() as session:
        record = session.get(UserSession, session_id)
        absolute_expiry = record.absolute_expires_at
        record.last_activity_at = prior_activity
        record.expires_at = prior_activity + timedelta(minutes=30)
        session.commit()

    refreshed = client.post("/auth/refresh", headers={"Origin": "https://app.pesaguard.co.ke"}, json={})
    assert refreshed.status_code == 200
    assert client.get_cookie("pesaguard_refresh_token") is not None
    with SessionLocal() as session:
        record = session.get(UserSession, session_id)
        assert record.last_activity_at.replace(tzinfo=timezone.utc) > prior_activity
        assert record.expires_at.timestamp() <= absolute_expiry.timestamp()
        idle_timeout = record.session_metadata["session_policy"]["idle_timeout_seconds"]
        last_activity = record.last_activity_at
        if last_activity.tzinfo is None:
            last_activity = last_activity.replace(tzinfo=timezone.utc)
        normalized_absolute_expiry = absolute_expiry
        if normalized_absolute_expiry.tzinfo is None:
            normalized_absolute_expiry = normalized_absolute_expiry.replace(tzinfo=timezone.utc)
        expected_idle_expiry = min(
            last_activity + timedelta(seconds=idle_timeout),
            normalized_absolute_expiry,
        )
        actual_expiry = record.expires_at
        if actual_expiry.tzinfo is None:
            actual_expiry = actual_expiry.replace(tzinfo=timezone.utc)
        assert actual_expiry == expected_idle_expiry
        assert record.absolute_expires_at.timestamp() == absolute_expiry.timestamp()
    _clean(email, tenant_id)


def test_idle_expiry_marks_session_expired_and_rejects_access(client):
    email = f"session-idle-expiry-{uuid.uuid4().hex}@example.com"
    registration_response = client.post(
        "/auth/register",
        json={
            "username": "session-idle-expiry",
            "email": email,
            "password": "StrongPass123!",
            "terms_accepted": True,
        },
    )
    assert registration_response.status_code == 201, registration_response.get_data(as_text=True)
    registration = registration_response.get_json()
    tenant_id = registration["user"]["tenant_id"]
    verified = client.post(
        "/auth/verify-email",
        json={"email": email, "token": registration["verification_token"], "tenant_id": tenant_id, "device_id": "device-expiry"},
    )
    assert verified.status_code == 200
    result = verified.get_json()
    with SessionLocal() as session:
        record = session.get(UserSession, result["session_id"])
        record.last_activity_at = datetime.now(timezone.utc) - timedelta(minutes=31)
        session.commit()

    refresh_response = client.post(
        "/auth/refresh",
        headers={"Origin": "https://app.pesaguard.co.ke"},
        json={},
    )
    assert refresh_response.status_code == 401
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
