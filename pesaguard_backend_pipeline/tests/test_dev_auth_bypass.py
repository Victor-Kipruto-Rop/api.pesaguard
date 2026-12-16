import pytest
from flask import Flask, jsonify

import auth_rbac
from rate_limiter import rate_limit


@pytest.fixture
def local_dev_bypass(monkeypatch):
    for name in ("PESAGUARD_ENV", "ENVIRONMENT", "FLASK_ENV"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("PESAGUARD_DEV_AUTH_BYPASS", "true")
    monkeypatch.setenv("PESAGUARD_API_URL", "http://127.0.0.1:5001")
    monkeypatch.setenv("PESAGUARD_PUBLIC_API_BASE_URL", "http://127.0.0.1:5001")
    monkeypatch.setenv("PESAGUARD_APP_URL", "http://127.0.0.1:5173")
    monkeypatch.setenv("PESAGUARD_WEBAUTHN_ORIGIN", "http://127.0.0.1:5173")
    monkeypatch.setenv("PESAGUARD_WEBAUTHN_RP_ID", "127.0.0.1")
    monkeypatch.setenv("PESAGUARD_ALLOWED_ORIGIN", "http://127.0.0.1:5173")
    monkeypatch.setenv("PESAGUARD_COOKIE_DOMAIN", "")
    return monkeypatch


def test_local_anonymous_request_receives_full_dev_principal(local_dev_bypass):
    app = Flask(__name__)

    @app.get("/protected")
    @auth_rbac.require_auth("manage:all_tenants")
    def protected():
        principal = auth_rbac.get_current_user()
        return jsonify({
            "user_id": principal.user_id,
            "tenant_id": principal.tenant_id,
            "role": principal.roles[0],
        })

    response = app.test_client().get("/protected", headers={"Host": "127.0.0.1:5001"})

    assert response.status_code == 200
    assert response.json == {
        "user_id": "dev-admin",
        "tenant_id": "default",
        "role": "super-admin",
    }
    principal = auth_rbac.dev_auth_bypass_principal()
    assert "manage:all_tenants" in principal.permissions
    assert auth_rbac.AuthRBAC.check_tenant_access(principal, "default")
    assert not auth_rbac.AuthRBAC.check_tenant_access(principal, "another-tenant")


def test_bypass_is_disabled_for_non_local_hosts_and_authenticated_requests(local_dev_bypass):
    app = Flask(__name__)

    @app.get("/protected")
    @auth_rbac.require_auth()
    def protected():
        return "unexpected access"

    client = app.test_client()
    remote_host_response = client.get(
        "/protected",
        headers={"Host": "api.pesaguard.co.ke"},
    )
    credential_response = client.get(
        "/protected",
        headers={"Host": "localhost", "Authorization": "Bearer invalid"},
    )

    assert remote_host_response.status_code == 401
    assert credential_response.status_code == 401


@pytest.mark.parametrize("environment", ["production", "staging", "test"])
def test_bypass_configuration_fails_outside_development(local_dev_bypass, environment):
    local_dev_bypass.setenv("PESAGUARD_ENVIRONMENT", environment)
    local_dev_bypass.setenv("APP_ENV", environment)

    with pytest.raises(RuntimeError, match="only when the application environment is development"):
        auth_rbac.assert_dev_auth_bypass_configuration()


def test_bypass_configuration_rejects_production_origins(local_dev_bypass):
    local_dev_bypass.setenv("PESAGUARD_APP_URL", "https://app.pesaguard.co.ke")

    with pytest.raises(RuntimeError, match="requires localhost"):
        auth_rbac.assert_dev_auth_bypass_configuration()


def test_auth_rate_limiter_is_skipped_for_anonymous_local_bypass(local_dev_bypass):
    app = Flask(__name__)

    @app.get("/limited")
    @rate_limit(max_requests_per_minute=1, endpoint_name="dev-bypass-test")
    def limited():
        return "ok"

    client = app.test_client()
    headers = {"Host": "localhost"}

    assert client.get("/limited", headers=headers).status_code == 200
    assert client.get("/limited", headers=headers).status_code == 200


def test_local_login_bypass_returns_a_preview_session_without_password_or_otp(local_dev_bypass):
    from app_4_advanced_features import app

    response = app.test_client().post(
        "/auth/login",
        headers={"Host": "localhost"},
        json={"email": "preview@example.test"},
    )

    assert response.status_code == 200
    assert response.json["user_id"] == "dev-admin"
    assert response.json["user"]["email_verified"] is True
    assert response.json["user"]["onboarding_completed"] is True
    assert response.json["session_id"] == "dev-session"
    assert response.json["access_token"].split(".")[1]
