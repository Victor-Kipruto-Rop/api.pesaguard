import uuid

import pytest

import app_4_advanced_features as advanced_features
from app_4_advanced_features import app
from test_config import patch_distributed_auth_rate_limiter, post_public_registration


@pytest.fixture(autouse=True)
def distributed_auth_rate_limiter(monkeypatch):
    patch_distributed_auth_rate_limiter(monkeypatch)


def test_login_refresh_cookie_restores_session_without_browser_stored_token():
    app.config["TESTING"] = True
    email = f"refresh-cookie-{uuid.uuid4().hex}@example.com"
    client = app.test_client()
    registration = post_public_registration(
        client,
        app,
        {
            "username": email,
            "email": email,
            "password": "StrongPass123!",
            "tenant_id": "refresh-cookie-tenant",
            "display_name": "Refresh Cookie User",
        },
    )
    assert registration.status_code == 201
    registered = registration.get_json()

    verified = client.post(
        "/auth/verify-email",
        json={
            "email": email,
            "token": registered["verification_token"],
            "tenant_id": registered["user"]["tenant_id"],
        },
        base_url="https://localhost",
    )
    assert verified.status_code == 200
    assert any(
        cookie.startswith("pesaguard_auth_refresh=")
        and "HttpOnly" in cookie
        and "Secure" in cookie
        and "SameSite=Lax" in cookie
        and "Path=/api/v1/auth/refresh" in cookie
        for cookie in verified.headers.getlist("Set-Cookie")
    )

    client.set_cookie(
        "pesaguard_auth_refresh",
        verified.get_json()["refresh_token"],
        path="/",
        secure=True,
    )
    restored = client.post(
        "/auth/refresh",
        json={},
        base_url="https://localhost",
    )

    assert restored.status_code == 200, restored.get_data(as_text=True)
    payload = restored.get_json()
    assert payload["access_token"]
    assert payload["refresh_token"]
    assert payload["session_id"] == verified.get_json()["session_id"]
    assert payload["user_id"] == registered["user"]["id"]
    assert payload["tenant_id"] == registered["user"]["tenant_id"]
    assert payload["username"] == email
    assert any(
        cookie.startswith("pesaguard_auth_refresh=")
        and "HttpOnly" in cookie
        and "Secure" in cookie
        and "SameSite=Lax" in cookie
        for cookie in restored.headers.getlist("Set-Cookie")
    )

    replayed = client.post(
        "/auth/refresh",
        json={},
        base_url="https://localhost",
    )
    assert replayed.status_code == 401
    assert any(
        cookie.startswith("pesaguard_auth_refresh=;")
        and "Max-Age=0" in cookie
        for cookie in replayed.headers.getlist("Set-Cookie")
    )


def test_auth_cors_allows_credentials_only_for_configured_frontend(monkeypatch):
    allowed_origin = "https://app.pesaguard.co.ke"
    monkeypatch.setenv("PESAGUARD_ALLOWED_ORIGINS", allowed_origin)
    monkeypatch.delenv("PESAGUARD_ALLOWED_ORIGIN", raising=False)
    client = app.test_client()

    allowed = client.options(
        "/auth/refresh",
        headers={
            "Origin": allowed_origin,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    assert allowed.headers["Access-Control-Allow-Origin"] == allowed_origin
    assert allowed.headers["Access-Control-Allow-Credentials"] == "true"

    rejected = client.options(
        "/auth/refresh",
        headers={
            "Origin": "https://untrusted.example",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    assert "Access-Control-Allow-Origin" not in rejected.headers
    assert "Access-Control-Allow-Credentials" not in rejected.headers


@pytest.mark.parametrize(
    ("environment", "base_url", "secure"),
    [
        ("development", "http://127.0.0.1", False),
        ("development", "https://localhost", True),
        ("production", "http://127.0.0.1", True),
    ],
)
def test_refresh_cookie_uses_secure_only_for_https_or_non_local_environments(
    monkeypatch, environment, base_url, secure
):
    monkeypatch.setattr(advanced_features, "runtime_environment", lambda: environment)

    with app.test_request_context("/", base_url=base_url):
        response = advanced_features._set_auth_refresh_cookie(
            advanced_features.jsonify({"ok": True}),
            "test-refresh-token",
        )

    cookie = next(
        cookie for cookie in response.headers.getlist("Set-Cookie")
        if cookie.startswith("pesaguard_auth_refresh=")
    )
    assert ("Secure" in cookie) is secure
