"""Backend tests for Google/Microsoft OIDC SSO init and callback flows.

Covers:
- Init endpoint behavior when provider is not configured (503).
- Init endpoint redirect + encrypted state cookie when configured (302).
- Callback validation: missing code/state, missing state cookie, state mismatch,
  expired state, invalid ID token, token exchange failure.
- Account linking: existing ExternalIdentity, email-match link, auto-provision
  of new user + tenant.
- Successful session creation: HttpOnly session cookie + redirect to /dashboard.
"""

from __future__ import annotations

import base64
import json
import time
import uuid
from datetime import datetime, timezone, timedelta
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

import jwt
import pytest
import requests
from cryptography.hazmat.primitives.asymmetric.rsa import (
    RSAPrivateKey,
    RSAPublicKey,
    generate_private_key,
)
from cryptography.hazmat.primitives import serialization
from jwt.algorithms import RSAAlgorithm

from auth_rbac import AuthRBAC


def _make_rsa_keypair():
    private_key = generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    return private_key, public_key


def _private_key_pem(private_key):
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")


def _public_key_jwk(public_key, kid="test-kid-1"):
    jwk = json.loads(RSAAlgorithm.to_jwk(public_key))
    jwk["kid"] = kid
    jwk["use"] = "sig"
    return jwk


def _make_id_token(
    private_key,
    *,
    client_id,
    issuer,
    subject="sso-subject-123",
    email="user@example.com",
    email_verified=True,
    nonce=None,
    expired=False,
    tenant_id=None,
    kid="test-kid-1",
):
    now = datetime.now(timezone.utc)
    payload = {
        "iss": issuer,
        "aud": client_id,
        "sub": subject,
        "email": email,
        "email_verified": email_verified,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=-10 if expired else 3600)).timestamp()),
        "nonce": nonce,
    }
    if tenant_id is not None:
        payload["tid"] = tenant_id
    if nonce is None:
        payload.pop("nonce", None)
    headers = {"kid": kid, "alg": "RS256", "typ": "JWT"}
    return jwt.encode(
        payload, _private_key_pem(private_key), algorithm="RS256", headers=headers
    )


class _FakeResponse:
    def __init__(self, json_data, status_code=200, raise_error=False):
        self._json = json_data
        self.status_code = status_code
        self.ok = status_code < 400
        self._raise = raise_error

    def raise_for_status(self):
        if self._raise:
            raise Exception("upstream error")

    def json(self):
        return self._json


def _encrypted_state(api_routes, state, nonce, provider, *, mode="register", ts=None):
    return api_routes.encrypt_value({
        "state": state,
        "nonce": nonce,
        "provider": provider,
        "mode": mode,
        "code_verifier": "test-code-verifier",
        "ts": int(time.time()) if ts is None else ts,
    })


def _assert_error_redirect(response, error_code, mode="register"):
    assert response.status_code == 302
    location = urlparse(response.headers["Location"])
    assert location.path == ("/register" if mode == "register" else "/login")
    assert parse_qs(location.query)["error"] == [error_code]


def _set_state_cookie(client, encrypted_state, provider):
    client.set_cookie(
        "pesaguard_sso_state",
        encrypted_state,
        path=f"/api/v1/auth/{provider}/callback",
    )


def test_local_compose_wires_social_oauth_secrets_only_to_dashboard_api():
    from pathlib import Path

    import yaml

    compose_path = Path(__file__).resolve().parents[2] / "infra" / "compose.dev.yml"
    compose = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    services = compose["services"]
    api_environment = services["dashboard_api"]["environment"]

    assert api_environment["GOOGLE_CLIENT_ID"] == "${GOOGLE_CLIENT_ID:-}"
    assert api_environment["GOOGLE_CLIENT_SECRET"] == "${GOOGLE_CLIENT_SECRET:-}"
    assert api_environment["MICROSOFT_CLIENT_ID"] == "${MICROSOFT_CLIENT_ID:-}"
    assert api_environment["MICROSOFT_CLIENT_SECRET"] == "${MICROSOFT_CLIENT_SECRET:-}"
    assert api_environment["PESAGUARD_BASE_URL"] == "${PESAGUARD_BASE_URL:-http://127.0.0.1:5001}"
    assert api_environment["PESAGUARD_APP_BASE_URL"] == "${PESAGUARD_APP_BASE_URL:-http://127.0.0.1:5174}"

    for service_name, service in services.items():
        if service_name == "dashboard_api":
            continue
        environment = service.get("environment", {})
        assert not {
            "GOOGLE_CLIENT_ID",
            "GOOGLE_CLIENT_SECRET",
            "MICROSOFT_CLIENT_ID",
            "MICROSOFT_CLIENT_SECRET",
        }.intersection(environment)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture()
def sso_app(tmp_path, monkeypatch):
    database_url = f"sqlite:///{tmp_path / 'sso_test.db'}"
    monkeypatch.setenv("DATABASE_URL", database_url)
    monkeypatch.setenv("PESAGUARD_API_AUTH_REQUIRED", "0")
    monkeypatch.setenv("JWT_SECRET_KEY", "sso-test-secret-key-0123456789abcdef0123")
    monkeypatch.setenv("PESAGUARD_BASE_URL", "https://api.pesaguard.test")
    monkeypatch.setenv("PESAGUARD_APP_BASE_URL", "https://app.pesaguard.test")
    monkeypatch.setenv("PESAGUARD_ALLOWED_ORIGINS", "https://app.pesaguard.test")
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "google-client-id")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "google-client-secret")
    monkeypatch.setenv("MICROSOFT_CLIENT_ID", "microsoft-client-id")
    monkeypatch.setenv("MICROSOFT_CLIENT_SECRET", "microsoft-client-secret")

    import importlib
    import api_routes
    importlib.reload(api_routes)
    import app as app_module

    importlib.reload(app_module)
    app_module.app.config["TESTING"] = True

    api_routes._ensure_sso_session_local()
    from models import Base
    Base.metadata.create_all(bind=api_routes._sso_engine)
    import auth_rbac
    auth_rbac._RevocationBase.metadata.create_all(bind=api_routes._sso_engine)
    auth_rbac.configure_revocation_store(
        api_routes._sso_engine,
        api_routes._sso_session_local,
    )

    yield app_module.app

    if api_routes._sso_engine:
        api_routes._sso_engine.dispose()


@pytest.fixture()
def client(sso_app):
    return sso_app.test_client()


@pytest.fixture()
def rsa_keypair():
    return _make_rsa_keypair()


@pytest.fixture()
def google_jwks(rsa_keypair):
    _, public_key = rsa_keypair
    return {"keys": [_public_key_jwk(public_key)]}


@pytest.fixture()
def microsoft_jwks(rsa_keypair):
    _, public_key = rsa_keypair
    return {"keys": [_public_key_jwk(public_key, kid="ms-kid-1")]}


# ---------------------------------------------------------------------------
# Init endpoint tests
# ---------------------------------------------------------------------------

def test_google_init_not_configured(client, monkeypatch):
    monkeypatch.delenv("GOOGLE_CLIENT_ID", raising=False)
    import importlib
    import api_routes
    importlib.reload(api_routes)

    response = client.get("/api/v1/auth/google")
    _assert_error_redirect(response, "sso_not_configured", mode="signin")


def test_microsoft_init_not_configured(client, monkeypatch):
    monkeypatch.delenv("MICROSOFT_CLIENT_ID", raising=False)
    import importlib
    import api_routes
    importlib.reload(api_routes)

    response = client.get("/api/v1/auth/microsoft")
    _assert_error_redirect(response, "sso_not_configured", mode="signin")


def test_postgres_global_external_identity_lookup_uses_restricted_function():
    from unittest.mock import Mock

    import api_routes

    identity = {
        "tenant_id": "tenant-123",
        "user_id": "user-123",
        "status": "active",
    }
    session = Mock()
    session.get_bind.return_value.dialect.name = "postgresql"
    session.execute.return_value.mappings.return_value.all.return_value = [identity]

    result = api_routes._find_external_identity(
        session,
        tenant_id=None,
        issuer="https://accounts.google.com",
        subject="google-subject",
    )

    assert result == identity
    statement = str(session.execute.call_args.args[0])
    assert "pesaguard_sso_lookup_external_identity" in statement
    assert session.execute.call_args.args[1] == {
        "issuer": "https://accounts.google.com",
        "subject": "google-subject",
    }


def test_postgres_sso_email_lookup_sets_tenant_before_loading_user():
    from unittest.mock import Mock

    import api_routes

    user = object()
    match = {"tenant_id": "tenant-123", "user_id": "user-123"}
    session = Mock()
    session.get_bind.return_value.dialect.name = "postgresql"
    session.execute.return_value.mappings.return_value.all.return_value = [match]
    session.get.return_value = user

    result = api_routes._find_user_by_email(
        session,
        email="User@example.com",
    )

    assert result is user
    lookup_statement = str(session.execute.call_args_list[0].args[0])
    assert "pesaguard_sso_lookup_user_email" in lookup_statement
    tenant_statement = str(session.execute.call_args_list[1].args[0])
    assert "set_config('app.tenant_id'" in tenant_statement
    assert session.execute.call_args_list[1].args[1] == {"tenant_id": "tenant-123"}
    session.get.assert_called_once()
    assert session.get.call_args.args[1] == "user-123"


def test_google_init_redirect(client, monkeypatch):
    response = client.get("/api/v1/auth/google?mode=register")
    assert response.status_code == 302
    location = response.headers["Location"]
    assert "accounts.google.com/o/oauth2/v2/auth" in location
    assert "client_id=google-client-id" in location
    assert "response_type=code" in location
    assert "scope=openid+email+profile" in location
    assert "nonce=" in location
    assert "state=" in location

    cookie = response.headers.getlist("Set-Cookie")
    state_cookie = [c for c in cookie if c.startswith("pesaguard_sso_state=")]
    assert len(state_cookie) == 1
    assert "HttpOnly" in state_cookie[0]
    assert "Secure" in state_cookie[0]
    assert "SameSite=Lax" in state_cookie[0]


def test_microsoft_init_redirect(client, monkeypatch):
    response = client.get("/api/v1/auth/microsoft")
    assert response.status_code == 302
    location = response.headers["Location"]
    assert "login.microsoftonline.com/common/oauth2/v2.0/authorize" in location
    assert "client_id=microsoft-client-id" in location
    assert "response_type=code" in location

    cookie = response.headers.getlist("Set-Cookie")
    state_cookie = [c for c in cookie if c.startswith("pesaguard_sso_state=")]
    assert len(state_cookie) == 1


def test_google_init_ignores_untrusted_tenant_id_and_preserves_mode(client):
    response = client.get("/api/v1/auth/google?tenant_id=tenant-abc&mode=register")
    assert response.status_code == 302
    location = response.headers["Location"]
    assert "tenant_id" not in location.split("?")[-1]
    state = parse_qs(urlparse(location).query)["state"][0]
    import api_routes
    cookie = response.headers.get("Set-Cookie", "").split(";", 1)[0].split("=", 1)[1]
    payload = api_routes.decrypt_value(cookie)
    assert payload["state"] == state
    assert payload["mode"] == "register"
    assert "code_verifier" in payload
    assert "code_challenge_method=S256" in location


# ---------------------------------------------------------------------------
# Callback validation tests
# ---------------------------------------------------------------------------

def test_callback_missing_code(client):
    response = client.get("/api/v1/auth/google/callback?state=abc")
    _assert_error_redirect(response, "invalid_state", mode="signin")


def test_callback_missing_state(client):
    response = client.get("/api/v1/auth/google/callback?code=auth-code-123")
    _assert_error_redirect(response, "invalid_state", mode="signin")


def test_callback_provider_error(client):
    response = client.get(
        "/api/v1/auth/google/callback?error=access_denied&error_description=User+denied+consent"
    )
    _assert_error_redirect(response, "oauth_denied", mode="signin")


def test_callback_state_cookie_missing(client):
    response = client.get("/api/v1/auth/google/callback?code=auth-code-123&state=abc")
    _assert_error_redirect(response, "invalid_state", mode="signin")


def test_callback_state_mismatch(client):
    import api_routes
    encrypted = _encrypted_state(api_routes, "cookie-state", "cookie-nonce", "google")
    _set_state_cookie(client, encrypted, "google")

    response = client.get(
        "/api/v1/auth/google/callback?code=auth-code-123&state=param-state",
    )
    _assert_error_redirect(response, "invalid_state")


def test_callback_state_expired(client):
    import api_routes
    encrypted = _encrypted_state(
        api_routes,
        "cookie-state",
        "cookie-nonce",
        "google",
        ts=int(time.time()) - 700,
    )
    _set_state_cookie(client, encrypted, "google")

    response = client.get(
        "/api/v1/auth/google/callback?code=auth-code-123&state=cookie-state",
    )
    _assert_error_redirect(response, "state_expired")


# ---------------------------------------------------------------------------
# ID token verification tests
# ---------------------------------------------------------------------------

def test_callback_id_token_invalid(client, rsa_keypair, google_jwks):
    private_key, _ = rsa_keypair
    import api_routes
    encrypted = _encrypted_state(api_routes, "cookie-state", "cookie-nonce", "google")
    _set_state_cookie(client, encrypted, "google")

    with patch("api_routes.requests.get") as mock_get, patch(
        "api_routes.requests.post"
    ) as mock_post:
        mock_get.return_value = _FakeResponse(google_jwks)
        mock_post.return_value = _FakeResponse({"id_token": "not-a-real.jwt.token"})

        response = client.get(
            "/api/v1/auth/google/callback?code=auth-code-123&state=cookie-state",
        )

    _assert_error_redirect(response, "social_auth_failed")


def test_callback_rejects_unverified_provider_email(client, rsa_keypair, google_jwks):
    private_key, _ = rsa_keypair
    import api_routes
    encrypted = _encrypted_state(api_routes, "cookie-state", "cookie-nonce", "google")
    id_token = _make_id_token(
        private_key,
        client_id="google-client-id",
        issuer="https://accounts.google.com",
        email="unverified@example.com",
        email_verified=False,
        nonce="cookie-nonce",
    )
    client.set_cookie("pesaguard_sso_state", encrypted)
    with patch("api_routes.requests.get") as mock_get, patch(
        "api_routes.requests.post"
    ) as mock_post:
        mock_get.return_value = _FakeResponse(google_jwks)
        mock_post.return_value = _FakeResponse({"id_token": id_token})
        response = client.get(
            "/api/v1/auth/google/callback?code=auth-code-123&state=cookie-state",
        )

    _assert_error_redirect(response, "email_not_verified")
    assert not any(cookie.startswith("pesaguard_session=") for cookie in response.headers.getlist("Set-Cookie"))


def test_callback_id_token_nonce_mismatch(client, rsa_keypair, google_jwks):
    private_key, _ = rsa_keypair
    import api_routes
    encrypted = _encrypted_state(api_routes, "cookie-state", "expected-nonce", "google")

    id_token = _make_id_token(
        private_key,
        client_id="google-client-id",
        issuer="https://accounts.google.com",
        nonce="different-nonce",
    )
    _set_state_cookie(client, encrypted, "google")

    with patch("api_routes.requests.get") as mock_get, patch(
        "api_routes.requests.post"
    ) as mock_post:
        mock_get.return_value = _FakeResponse(google_jwks)
        mock_post.return_value = _FakeResponse({"id_token": id_token})

        response = client.get(
            "/api/v1/auth/google/callback?code=auth-code-123&state=cookie-state",
        )

    _assert_error_redirect(response, "social_auth_failed")


def test_callback_token_exchange_failed(client, rsa_keypair, google_jwks):
    import api_routes
    encrypted = _encrypted_state(api_routes, "cookie-state", "cookie-nonce", "google")
    _set_state_cookie(client, encrypted, "google")

    with patch("api_routes.requests.get") as mock_get, patch(
        "api_routes.requests.post"
    ) as mock_post:
        mock_get.return_value = _FakeResponse(google_jwks)
        mock_post.side_effect = requests.ConnectionError("network down")

        response = client.get(
            "/api/v1/auth/google/callback?code=auth-code-123&state=cookie-state",
        )

    _assert_error_redirect(response, "social_auth_failed")


def test_callback_missing_id_token(client, google_jwks):
    import api_routes
    encrypted = _encrypted_state(api_routes, "cookie-state", "cookie-nonce", "google")
    _set_state_cookie(client, encrypted, "google")

    with patch("api_routes.requests.get") as mock_get, patch(
        "api_routes.requests.post"
    ) as mock_post:
        mock_get.return_value = _FakeResponse(google_jwks)
        mock_post.return_value = _FakeResponse({"access_token": "some-token"})

        response = client.get(
            "/api/v1/auth/google/callback?code=auth-code-123&state=cookie-state",
        )

    _assert_error_redirect(response, "social_auth_failed")


# ---------------------------------------------------------------------------
# Account linking tests
# ---------------------------------------------------------------------------

def test_callback_auto_provisions_new_user_and_tenant(
    client, rsa_keypair, google_jwks
):
    private_key, _ = rsa_keypair
    import api_routes
    encrypted = _encrypted_state(api_routes, "cookie-state", "cookie-nonce", "google")
    _set_state_cookie(client, encrypted, "google")

    id_token = _make_id_token(
        private_key,
        client_id="google-client-id",
        issuer="https://accounts.google.com",
        subject="google-subject-abc",
        email="newuser@example.com",
        nonce="cookie-nonce",
    )

    with patch("api_routes.requests.get") as mock_get, patch(
        "api_routes.requests.post"
    ) as mock_post:
        mock_get.return_value = _FakeResponse(google_jwks)
        mock_post.return_value = _FakeResponse({"id_token": id_token})

        response = client.get(
            "/api/v1/auth/google/callback?code=auth-code-123&state=cookie-state",
        )

    assert response.status_code == 302
    assert response.headers["Location"] == "https://app.pesaguard.test/sso/callback?mode=register"

    cookie = response.headers.getlist("Set-Cookie")
    session_cookie = [c for c in cookie if c.startswith("pesaguard_session=")]
    assert len(session_cookie) == 1
    assert "HttpOnly" in session_cookie[0]
    assert "Secure" in session_cookie[0]
    assert "SameSite=Strict" in session_cookie[0]
    assert "Path=/api/v1/auth/sso/exchange" in session_cookie[0]
    assert session_cookie[0].split(";", 1)[0].split("=", 1)[1].startswith("sso_")

    cleared = [c for c in cookie if c.startswith("pesaguard_sso_state=") and "Max-Age=0" in c]
    assert len(cleared) == 1

    from api_routes import _sso_session
    from models import UserAccount, ExternalIdentity, TenantRecord

    session = _sso_session()
    try:
        user = (
            session.query(UserAccount)
            .filter_by(email="newuser@example.com")
            .one_or_none()
        )
        assert user is not None
        assert user.roles == ["org-admin"]
        assert user.password_hash is None
        assert user.attributes["sso_provider"] == "google-oidc"
        assert user.attributes["onboarding_completed"] is False
        assert user.attributes["onboarding"]["required"] is True

        tenant = (
            session.query(TenantRecord)
            .filter_by(tenant_id=user.tenant_id)
            .one_or_none()
        )
        assert tenant is not None
        assert tenant.status == "active"
        assert tenant.owner_user_id == user.id
        from auth_rbac import AuthRBAC
        assert "manage:providers" in AuthRBAC._get_permissions_for_roles(user.roles)

        ext_id = (
            session.query(ExternalIdentity)
            .filter_by(
                tenant_id=user.tenant_id,
                issuer="https://accounts.google.com",
                subject="google-subject-abc",
            )
            .one_or_none()
        )
        assert ext_id is not None
        assert ext_id.user_id == user.id
        assert ext_id.email == "newuser@example.com"
    finally:
        session.close()


def test_sso_handoff_exchanges_once_and_routes_new_user_to_onboarding(
    client, rsa_keypair, google_jwks
):
    private_key, _ = rsa_keypair
    import api_routes

    encrypted = _encrypted_state(api_routes, "handoff-state", "handoff-nonce", "google")
    _set_state_cookie(client, encrypted, "google")
    id_token = _make_id_token(
        private_key,
        client_id="google-client-id",
        issuer="https://accounts.google.com",
        subject="handoff-subject",
        email="handoff@example.com",
        nonce="handoff-nonce",
    )

    with patch("api_routes.requests.get") as mock_get, patch(
        "api_routes.requests.post"
    ) as mock_post:
        mock_get.return_value = _FakeResponse(google_jwks)
        mock_post.return_value = _FakeResponse({"id_token": id_token})
        callback = client.get(
            "/api/v1/auth/google/callback?code=auth-code-123&state=handoff-state",
        )

    assert callback.status_code == 302
    assert callback.headers["Location"] == "https://app.pesaguard.test/sso/callback?mode=register"
    assert "access_token" not in callback.headers["Location"]

    exchange = client.post(
        "/api/v1/auth/sso/exchange",
        base_url="https://localhost",
    )
    assert exchange.status_code == 200, exchange.get_json()
    payload = exchange.get_json()
    assert payload["access_token"]
    assert payload["refresh_token"]
    assert payload["expires_in"] > 0
    assert payload["user"]["tenant_id"] == payload["tenant_id"]
    assert any(
        cookie.startswith("pesaguard_session=;") and "Max-Age=0" in cookie
        for cookie in exchange.headers.getlist("Set-Cookie")
    )
    from auth_rbac import _revocation_engine, _session_is_active
    assert str(api_routes._sso_engine.url) == str(_revocation_engine.url)
    assert _session_is_active(payload["session_id"], payload["user_id"], payload["tenant_id"])
    assert AuthRBAC.verify_token(payload["access_token"]) is not None

    replay = client.post("/api/v1/auth/sso/exchange", base_url="https://localhost")
    assert replay.status_code == 401

    import app_4_advanced_features as auth_app_module
    import auth_rbac as top_level_auth
    import pesaguard_backend_pipeline.auth_rbac as package_auth
    assert top_level_auth is package_auth
    assert auth_app_module.AuthRBAC is AuthRBAC
    original_engine = auth_app_module.engine
    original_session_local = auth_app_module.SessionLocal
    try:
        auth_app_module.engine = api_routes._sso_engine
        auth_app_module.SessionLocal = api_routes._sso_session_local
        onboarding = auth_app_module.app.test_client().get(
            "/auth/onboarding",
            headers={"Authorization": f"Bearer {payload['access_token']}"},
        )
        assert onboarding.status_code == 200, onboarding.get_json()
        assert onboarding.get_json()["onboarding_required"] is True
    finally:
        auth_app_module.engine = original_engine
        auth_app_module.SessionLocal = original_session_local


def test_canonical_fastapi_mount_exposes_social_auth_and_credentialed_cors(client, monkeypatch):
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "google-client-id")
    monkeypatch.setenv("PESAGUARD_BASE_URL", "https://api.pesaguard.test")
    monkeypatch.setenv("PESAGUARD_APP_BASE_URL", "https://app.pesaguard.test")
    monkeypatch.setenv("PESAGUARD_ALLOWED_ORIGINS", "https://app.pesaguard.test")
    from fastapi.testclient import TestClient
    import importlib
    from pesaguard_backend_pipeline import fastapi_app

    fastapi_app = importlib.reload(fastapi_app)

    with TestClient(fastapi_app.app) as canonical_client:
        response = canonical_client.get(
            "/api/v1/auth/google?mode=register",
            headers={"Origin": "https://app.pesaguard.test"},
            follow_redirects=False,
        )
    assert response.status_code == 302
    assert "accounts.google.com/o/oauth2/v2/auth" in response.headers["Location"]
    assert response.headers["Access-Control-Allow-Origin"] == "https://app.pesaguard.test"
    assert response.headers["Access-Control-Allow-Credentials"] == "true"
    state_cookie = next(
        cookie for cookie in response.headers.get_list("Set-Cookie")
        if cookie.startswith("pesaguard_sso_state=")
    )
    assert "HttpOnly" in state_cookie
    assert "Secure" in state_cookie
    assert "SameSite=Lax" in state_cookie


def test_callback_links_existing_external_identity(
    client, rsa_keypair, google_jwks
):
    private_key, _ = rsa_keypair
    import api_routes
    encrypted = _encrypted_state(api_routes, "cookie-state", "cookie-nonce", "google")
    _set_state_cookie(client, encrypted, "google")

    id_token = _make_id_token(
        private_key,
        client_id="google-client-id",
        issuer="https://accounts.google.com",
        subject="existing-subject",
        email="existing@example.com",
        nonce="cookie-nonce",
    )

    from api_routes import _sso_session
    from models import UserAccount, ExternalIdentity, TenantRecord

    session = _sso_session()
    try:
        tenant = TenantRecord(
            platform_id="default",
            slug="tenant-existing",
            name="Existing Tenant",
            status="active",
            tenant_id="tenant-existing",
        )
        session.add(tenant)
        user = UserAccount(
            id="user-existing",
            tenant_id="tenant-existing",
            username="existing",
            email="existing@example.com",
            password_hash=None,
            roles=["operator"],
            status="active",
        )
        session.add(user)
        ext = ExternalIdentity(
            id=str(uuid.uuid4()),
            tenant_id="tenant-existing",
            user_id="user-existing",
            issuer="https://accounts.google.com",
            subject="existing-subject",
            email="existing@example.com",
            status="active",
            claims={},
        )
        session.add(ext)
        session.commit()
    finally:
        session.close()

    with patch("api_routes.requests.get") as mock_get, patch(
        "api_routes.requests.post"
    ) as mock_post:
        mock_get.return_value = _FakeResponse(google_jwks)
        mock_post.return_value = _FakeResponse({"id_token": id_token})

        response = client.get(
            "/api/v1/auth/google/callback?code=auth-code-123&state=cookie-state",
        )

    assert response.status_code == 302
    assert response.headers["Location"] == "https://app.pesaguard.test/sso/callback?mode=register"



def test_callback_links_by_email_match(client, rsa_keypair, google_jwks):
    private_key, _ = rsa_keypair
    import api_routes
    encrypted = _encrypted_state(api_routes, "cookie-state", "cookie-nonce", "google")
    _set_state_cookie(client, encrypted, "google")

    id_token = _make_id_token(
        private_key,
        client_id="google-client-id",
        issuer="https://accounts.google.com",
        subject="new-subject-for-existing-email",
        email="emailmatch@example.com",
        nonce="cookie-nonce",
    )

    from api_routes import _sso_session
    from models import UserAccount, TenantRecord

    session = _sso_session()
    try:
        tenant = TenantRecord(
            platform_id="default",
            slug="tenant-email",
            name="Email Tenant",
            status="active",
            tenant_id="tenant-email",
        )
        session.add(tenant)
        user = UserAccount(
            id="user-email",
            tenant_id="tenant-email",
            username="emailmatch",
            email="emailmatch@example.com",
            password_hash="existing-password-hash",
            roles=["operator"],
            status="active",
            attributes={
                "onboarding_completed": False,
                "onboarding": {
                    "required": True,
                    "current_step": "workspace",
                    "data": {"organization_name": "Existing Workspace"},
                },
            },
        )
        session.add(user)
        session.commit()
    finally:
        session.close()

    with patch("api_routes.requests.get") as mock_get, patch(
        "api_routes.requests.post"
    ) as mock_post:
        mock_get.return_value = _FakeResponse(google_jwks)
        mock_post.return_value = _FakeResponse({"id_token": id_token})

        response = client.get(
            "/api/v1/auth/google/callback?code=auth-code-123&state=cookie-state",
        )

    assert response.status_code == 302
    assert response.headers["Location"] == "https://app.pesaguard.test/sso/callback?mode=register"

    from api_routes import _sso_session
    from models import ExternalIdentity

    session = _sso_session()
    try:
        linked_user = (
            session.query(UserAccount)
            .filter_by(email="emailmatch@example.com")
            .one()
        )
        assert linked_user.id == "user-email"
        assert linked_user.password_hash == "existing-password-hash"
        assert linked_user.attributes["onboarding"]["current_step"] == "workspace"
        assert session.query(UserAccount).filter_by(email="emailmatch@example.com").count() == 1
        ext = (
            session.query(ExternalIdentity)
            .filter_by(
                tenant_id="tenant-email", subject="new-subject-for-existing-email"
            )
            .one_or_none()
        )
        assert ext is not None
        assert ext.user_id == "user-email"
    finally:
        session.close()


def test_callback_microsoft_auto_provisions(client, rsa_keypair, microsoft_jwks):
    private_key, _ = rsa_keypair
    import api_routes
    encrypted = _encrypted_state(api_routes, "cookie-state-ms", "cookie-nonce-ms", "microsoft")
    _set_state_cookie(client, encrypted, "microsoft")
    tenant_id = "11111111-1111-4111-8111-111111111111"

    id_token = _make_id_token(
        private_key,
        client_id="microsoft-client-id",
        issuer=f"https://login.microsoftonline.com/{tenant_id}/v2.0",
        subject="ms-subject-xyz",
        email="microsoftuser@example.com",
        nonce="cookie-nonce-ms",
        tenant_id=tenant_id,
        kid="ms-kid-1",
    )

    with patch("api_routes.requests.get") as mock_get, patch(
        "api_routes.requests.post"
    ) as mock_post:
        mock_get.return_value = _FakeResponse(microsoft_jwks)
        mock_post.return_value = _FakeResponse({"id_token": id_token})

        response = client.get(
            "/api/v1/auth/microsoft/callback?code=auth-code-123&state=cookie-state-ms",
        )

    assert response.status_code == 302
    assert response.headers["Location"] == "https://app.pesaguard.test/sso/callback?mode=register"

    cookie = response.headers.getlist("Set-Cookie")
    session_cookie = [c for c in cookie if c.startswith("pesaguard_session=")]
    assert len(session_cookie) == 1
