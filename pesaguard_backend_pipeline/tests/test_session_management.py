import pytest

from test_config import configure_test_database

configure_test_database()

from app_4_advanced_features import SessionLocal, app
from auth_rbac import AuthRBAC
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

    with SessionLocal() as session:
        first_record = session.get(UserSession, first["session_id"])
        assert first_record.state == "ACTIVE"
        assert first_record.device_id == "device-a"
        assert first_record.authentication_method == "email_verification"
        assert first_record.absolute_expires_at is not None
        assert first_record.last_activity_at is not None
        assert first_record.session_metadata["roles"]
        assert first_record.session_metadata["permissions"]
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

    assert client.get("/auth/verify").status_code == 200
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
