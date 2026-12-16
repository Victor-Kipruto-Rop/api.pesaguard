from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse
import uuid

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
import pytest

import app_4_advanced_features as advanced
from app_4_advanced_features import SessionLocal, app
from models import PasswordCredential, UserAccount, UserIdentity, UserSession


_SIGNING_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_OTHER_SIGNING_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_CLIENT_ID = "google-client-id"
_REDIRECT_URI = "https://api.pesaguard.co.ke/api/v1/auth/google/callback"


class _TestJwksClient:
    def __init__(self, signing_key):
        self.signing_key = signing_key

    def get_signing_key_from_jwt(self, _token):
        return SimpleNamespace(key=self.signing_key.public_key())


@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


@pytest.fixture
def google_configuration(monkeypatch):
    monkeypatch.setenv("PESAGUARD_GOOGLE_SIGN_IN_ENABLED", "true")
    monkeypatch.setenv("GOOGLE_CLIENT_ID", _CLIENT_ID)
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "test-google-client-secret")
    monkeypatch.setenv("GOOGLE_REDIRECT_URI", _REDIRECT_URI)
    monkeypatch.setenv("PESAGUARD_APP_URL", "https://app.pesaguard.co.ke")
    monkeypatch.setenv("PESAGUARD_TRUST_GEO_HEADERS", "1")
    monkeypatch.setenv("PESAGUARD_TRUSTED_PROXY_COUNT", "1")
    monkeypatch.setenv("PESAGUARD_TRUSTED_PROXY_CIDRS", "10.0.0.0/8")
    monkeypatch.setenv("PESAGUARD_TRUSTED_FORWARDED_PROXY_CIDRS", "")
    monkeypatch.setattr(advanced, "_google_jwks_client", lambda: _TestJwksClient(_SIGNING_KEY))


def _id_token(
    *,
    nonce: str,
    email: str = "google.user@example.test",
    subject: str = "google-subject",
    audience: str = _CLIENT_ID,
    email_verified: bool = True,
    expires_at: int | None = None,
    signing_key=_SIGNING_KEY,
):
    now = datetime.now(UTC)
    return jwt.encode(
        {
            "iss": "https://accounts.google.com",
            "aud": audience,
            "sub": subject,
            "email": email,
            "email_verified": email_verified,
            "nonce": nonce,
            "iat": int(now.timestamp()),
            "exp": expires_at if expires_at is not None else int((now + timedelta(minutes=5)).timestamp()),
            "name": "Google User",
            "given_name": "Google",
            "family_name": "User",
        },
        signing_key,
        algorithm="RS256",
        headers={"kid": "test-key"},
    )


def _start_flow(client, *, next_path="/reports?q=recent"):
    response = client.get(
        "/api/v1/auth/google",
        query_string={"next": next_path},
        base_url="https://api.pesaguard.co.ke",
    )
    location = urlparse(response.headers["Location"])
    parameters = parse_qs(location.query)
    cookie_header = next(
        value for value in response.headers.getlist("Set-Cookie")
        if value.startswith("pesaguard_google_oauth=")
    )
    cookie_value = cookie_header.split(";", 1)[0].split("=", 1)[1]
    cookie_data = advanced._google_oauth_serializer().loads(
        cookie_value,
        max_age=advanced._GOOGLE_OAUTH_TTL_SECONDS,
    )
    return response, parameters, cookie_data


def _mock_token_exchange(monkeypatch, token):
    captured = []

    def exchange(url, **kwargs):
        captured.append((url, kwargs))
        return SimpleNamespace(status_code=200, json=lambda: {"id_token": token})

    monkeypatch.setattr(advanced.requests, "post", exchange)
    return captured


def test_google_authorization_start_sets_one_use_state_cookie_and_no_store(
    client,
    google_configuration,
):
    response, parameters, cookie_data = _start_flow(client)

    assert response.status_code == 302
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["Location"].startswith("https://accounts.google.com/o/oauth2/v2/auth?")
    assert parameters["client_id"] == [_CLIENT_ID]
    assert parameters["redirect_uri"] == [_REDIRECT_URI]
    assert parameters["response_type"] == ["code"]
    assert parameters["scope"] == ["openid email profile"]
    assert cookie_data["state"] == parameters["state"][0]
    assert len(cookie_data["nonce"]) >= 32
    cookie = next(value for value in response.headers.getlist("Set-Cookie") if value.startswith("pesaguard_google_oauth="))
    assert "Max-Age=600" in cookie
    assert "HttpOnly" in cookie
    assert "Secure" in cookie
    assert "SameSite=Lax" in cookie


def test_google_cancellation_redirects_to_login_without_upstream_query_details(
    client,
    google_configuration,
):
    _, state_parameters, _ = _start_flow(client)
    response = client.get(
        "/api/v1/auth/google/callback",
        query_string={
            "state": state_parameters["state"][0],
            "error": "access_denied",
            "error_description": "provider-internal-detail",
        },
        base_url="https://api.pesaguard.co.ke",
    )

    assert response.status_code == 302
    assert response.headers["Location"] == "https://app.pesaguard.co.ke/login?error=access_denied"
    assert response.headers["Cache-Control"] == "no-store"
    assert "provider-internal-detail" not in response.headers["Location"]


def test_google_callback_rejects_state_and_nonce_mismatches(client, google_configuration, monkeypatch):
    _, state_parameters, _ = _start_flow(client)
    called = []
    monkeypatch.setattr(advanced.requests, "post", lambda *_args, **_kwargs: called.append(True))
    state_mismatch = client.get(
        "/api/v1/auth/google/callback",
        query_string={"code": "authorization-code", "state": "not-the-returned-state"},
        base_url="https://api.pesaguard.co.ke",
    )
    assert state_mismatch.status_code == 302
    assert state_mismatch.headers["Location"] == "https://app.pesaguard.co.ke/login?error=invalid_state"
    assert state_mismatch.headers["Cache-Control"] == "no-store"
    assert not called

    _, state_parameters, cookie_data = _start_flow(client)
    token = _id_token(nonce="different-nonce")
    _mock_token_exchange(monkeypatch, token)
    nonce_mismatch = client.get(
        "/api/v1/auth/google/callback",
        query_string={"code": "authorization-code", "state": state_parameters["state"][0]},
        base_url="https://api.pesaguard.co.ke",
    )
    assert cookie_data["nonce"] != "different-nonce"
    assert nonce_mismatch.status_code == 302
    assert nonce_mismatch.headers["Location"] == "https://app.pesaguard.co.ke/login?error=invalid_nonce"
    assert nonce_mismatch.headers["Cache-Control"] == "no-store"


@pytest.mark.parametrize(
    ("token_options", "expected_code"),
    [
        ({"signing_key": _OTHER_SIGNING_KEY}, "invalid_id_token"),
        ({"expires_at": int((datetime.now(UTC) - timedelta(minutes=1)).timestamp())}, "invalid_id_token"),
        ({"audience": "another-google-client"}, "invalid_id_token"),
    ],
)
def test_google_id_token_signature_expiry_and_audience_are_verified(
    google_configuration,
    token_options,
    expected_code,
):
    token = _id_token(nonce="valid-nonce", **token_options)

    with pytest.raises(advanced.GoogleOIDCError) as error:
        advanced._google_userinfo_from_id_token(token, _CLIENT_ID)

    assert error.value.code == expected_code
    assert error.value.status_code == 401


def test_new_google_user_is_verified_resumes_onboarding_and_sets_shared_session_cookie(
    client,
    google_configuration,
    monkeypatch,
):
    email = "google.user@example.test"
    welcomes = []
    alerts = []
    monkeypatch.setattr(
        advanced,
        "send_welcome_onboarding_email",
        lambda **kwargs: welcomes.append(kwargs)
        or SimpleNamespace(ok=True, message_id="welcome-message", error_code=None),
    )
    monkeypatch.setattr(
        advanced,
        "send_new_login_detected_email",
        lambda **kwargs: alerts.append(kwargs)
        or SimpleNamespace(ok=True, message_id="security-message", error_code=None),
    )
    _, state_parameters, cookie_data = _start_flow(client)
    _mock_token_exchange(
        monkeypatch,
        _id_token(
            nonce=cookie_data["nonce"],
            email="  Google.User@Example.Test ",
            subject=f"google-{uuid.uuid4().hex}",
        ),
    )
    response = client.get(
        "/api/v1/auth/google/callback",
        query_string={"code": "authorization-code", "state": state_parameters["state"][0]},
        base_url="https://api.pesaguard.co.ke",
        headers={
            "CF-IPCountry": "KE",
            "X-Forwarded-For": "203.0.113.25",
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0",
        },
        environ_base={"REMOTE_ADDR": "10.0.0.1"},
    )

    assert response.status_code == 302
    assert response.headers["Location"] == "https://app.pesaguard.co.ke/onboarding?provider=google"
    assert response.headers["Cache-Control"] == "no-store"
    session_cookie = next(value for value in response.headers.getlist("Set-Cookie") if value.startswith("pesaguard_session="))
    assert "Domain=pesaguard.co.ke" in session_cookie
    assert "Path=/" in session_cookie
    assert "HttpOnly" in session_cookie
    assert "Secure" in session_cookie
    assert "SameSite=Lax" in session_cookie
    assert len(welcomes) == 1
    assert welcomes[0]["to"] == email
    assert len(alerts) == 1
    assert alerts[0]["ip_address"] == "203.0.113.25"
    assert alerts[0]["country"] == "KE"
    assert "Chrome" in alerts[0]["device"]
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email).one()
        assert account.attributes["email_verified"] is True
        assert account.attributes["onboarding_completed"] is False
        assert account.attributes["welcome_email_sent_at"]
        assert account.attributes["welcomeEmailSentAt"]
        assert account.google_sub
        user_session = session.query(UserSession).filter_by(user_id=account.id).one()
        assert user_session.authentication_method == "google_oidc"
        assert user_session.active is True
        session_id = user_session.id

    from fastapi.testclient import TestClient

    from pesaguard_backend_pipeline.canonical_app import app as canonical_app

    # The browser calls the public ASGI entry point for the second half of
    # Google sign-in; a Flask-only callback assertion cannot verify this.
    refresh_cookie = client.get_cookie("pesaguard_refresh_token", domain="pesaguard.co.ke")
    assert refresh_cookie is not None
    refresh_headers = {
        "Origin": "https://app.pesaguard.co.ke",
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0",
        "X-Forwarded-For": "203.0.113.25",
    }
    with TestClient(canonical_app, base_url="https://api.pesaguard.co.ke") as api_client:
        api_client.cookies.set("pesaguard_refresh_token", refresh_cookie.value, domain=".pesaguard.co.ke")
        refreshed = api_client.post("/api/v1/auth/refresh", json={}, headers=refresh_headers)
        assert refreshed.status_code == 200, refreshed.json()
        assert refreshed.headers["Access-Control-Allow-Credentials"] == "true"
        refreshed_session = refreshed.json()
        assert refreshed_session["session_id"] == session_id
        assert refreshed_session["email_verified"] is True
        assert refreshed_session["onboarding_completed"] is False
        assert "refresh_token" not in refreshed_session
        auth_headers = {"Authorization": f"Bearer {refreshed_session['access_token']}"}
        status = api_client.get("/api/v1/auth/onboarding", headers=auth_headers)
        assert status.status_code == 200, status.json()
        assert status.json()["onboarding_required"] is True
        access = api_client.get("/api/v1/auth/onboarding/access-resolution", headers=auth_headers)
        assert access.status_code == 200, access.json()
        assert access.json()["destination"] == "onboarding"
        assert status.json()["current_step"] == "welcome"
        for _ in range(2):
            started = api_client.post("/api/v1/auth/onboarding/start", headers=auth_headers, json={})
            assert started.status_code == 200, started.json()
            assert started.json()["current_step"] == "organization"
        progress_after_reload = api_client.get("/api/v1/auth/onboarding", headers=auth_headers).json()
        assert progress_after_reload["current_step"] == "organization"
        assert progress_after_reload["organization_id"] is None


def test_first_google_sign_in_keeps_session_when_notification_raises(
    client, google_configuration, monkeypatch, caplog,
):
    def unavailable(*args, **kwargs):
        raise ValueError("provider details that must not be logged")

    monkeypatch.setattr(advanced, "send_welcome_onboarding_email", unavailable)
    monkeypatch.setattr(advanced, "send_new_login_detected_email", unavailable)
    _, state_parameters, cookie_data = _start_flow(client)
    subject = f"google-{uuid.uuid4().hex}"
    _mock_token_exchange(
        monkeypatch,
        _id_token(nonce=cookie_data["nonce"], email=f"{subject}@example.test", subject=subject),
    )

    response = client.get(
        "/api/v1/auth/google/callback",
        query_string={"code": "authorization-code", "state": state_parameters["state"][0]},
        base_url="https://api.pesaguard.co.ke",
    )
    assert response.status_code == 302
    assert response.headers["Location"] == "https://app.pesaguard.co.ke/onboarding?provider=google"
    cookies = response.headers.getlist("Set-Cookie")
    assert any(cookie.startswith("pesaguard_session=") for cookie in cookies)
    assert any(cookie.startswith("pesaguard_refresh_token=") for cookie in cookies)
    assert "Google welcome email failed" in caplog.text
    assert "Google login alert failed" in caplog.text
    assert "provider details that must not be logged" not in caplog.text
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(google_sub=subject).one()
        assert not account.attributes.get("welcome_email_sent_at")
        assert account.attributes["onboarding_completed"] is False



def test_login_alert_ignores_geo_headers_from_untrusted_peer(client, monkeypatch):
    monkeypatch.setenv("PESAGUARD_TRUST_GEO_HEADERS", "1")
    monkeypatch.setenv("PESAGUARD_TRUSTED_PROXY_COUNT", "1")
    monkeypatch.setenv("PESAGUARD_TRUSTED_PROXY_CIDRS", "10.0.0.0/8")
    monkeypatch.setenv("PESAGUARD_TRUSTED_FORWARDED_PROXY_CIDRS", "")

    with client.application.test_request_context(
        "/",
        headers={
            "CF-IPCountry": "KE",
            "X-Geo-Country": "KE",
            "X-Geo-Latitude": "-1.2921",
        },
        environ_base={"REMOTE_ADDR": "203.0.113.25"},
    ):
        assert advanced._login_alert_country() == "Unknown"
        assert advanced._trusted_location_from_request() == {}


def test_google_sign_in_links_unverified_local_account_and_sends_welcome_only_once(
    client,
    google_configuration,
    monkeypatch,
):
    email = f"local-{uuid.uuid4().hex}@example.test"
    tenant_id = f"google-link-{uuid.uuid4().hex[:8]}"
    user_id = f"user_{uuid.uuid4().hex}"
    with SessionLocal() as session:
        session.add(UserAccount(
            id=user_id,
            tenant_id=tenant_id,
            username="local-user",
            email=email,
            roles=["operator"],
            permissions=[],
            attributes={"email_verified": False, "onboarding_completed": False},
            status="pending_verification",
        ))
        session.add(UserIdentity(
            user_id=user_id,
            tenant_id=tenant_id,
            external_id=f"external-{uuid.uuid4().hex}",
            email=email,
            email_verified=False,
            status="PENDING_VERIFICATION",
        ))
        session.commit()

    welcomes = []
    monkeypatch.setattr(
        advanced,
        "send_welcome_onboarding_email",
        lambda **kwargs: welcomes.append(kwargs)
        or SimpleNamespace(ok=True, message_id="welcome-message", error_code=None),
    )
    monkeypatch.setattr(
        advanced,
        "send_new_login_detected_email",
        lambda **_kwargs: SimpleNamespace(ok=True, message_id="security-message", error_code=None),
    )
    subject = f"linked-{uuid.uuid4().hex}"
    for _ in range(2):
        _, state_parameters, cookie_data = _start_flow(client)
        _mock_token_exchange(
            monkeypatch,
            _id_token(nonce=cookie_data["nonce"], email=email, subject=subject),
        )
        response = client.get(
            "/api/v1/auth/google/callback",
            query_string={"code": "authorization-code", "state": state_parameters["state"][0]},
            base_url="https://api.pesaguard.co.ke",
        )
        assert response.status_code == 302
        assert response.headers["Location"] == "https://app.pesaguard.co.ke/onboarding?provider=google"

    assert len(welcomes) == 1
    with SessionLocal() as session:
        account = session.get(UserAccount, user_id)
        identity = session.get(UserIdentity, user_id)
        assert account.google_sub == subject
        assert account.attributes["email_verified"] is True
        assert account.status == "active"
        assert identity.email_verified is True
        assert identity.status == "ACTIVE"


def test_unverified_google_email_is_rejected(client, google_configuration, monkeypatch):
    _, state_parameters, cookie_data = _start_flow(client)
    _mock_token_exchange(
        monkeypatch,
        _id_token(nonce=cookie_data["nonce"], email_verified=False),
    )

    response = client.get(
        "/api/v1/auth/google/callback",
        query_string={"code": "authorization-code", "state": state_parameters["state"][0]},
        base_url="https://api.pesaguard.co.ke",
    )

    assert response.status_code == 302
    assert response.headers["Location"] == "https://app.pesaguard.co.ke/login?error=EMAIL_NOT_VERIFIED"
    assert response.headers["Cache-Control"] == "no-store"


def test_production_session_cookie_forces_shared_domain_and_secure_flags(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    monkeypatch.setenv("PESAGUARD_COOKIE_DOMAIN", "")
    monkeypatch.setenv("PESAGUARD_REFRESH_COOKIE_SECURE", "0")

    with app.test_request_context("/", base_url="https://api.pesaguard.co.ke"):
        options = advanced._auth_session_cookie_options()

    assert options["domain"] == ".pesaguard.co.ke"
    assert options["path"] == "/"
    assert options["secure"] is True
    assert options["httponly"] is True
    assert options["samesite"] == "Lax"


def test_auth_session_responses_are_never_cached(client):
    response = client.post(
        "/auth/refresh",
        json={},
        base_url="https://api.pesaguard.co.ke",
    )

    assert response.status_code == 401
    assert response.headers["Cache-Control"] == "no-store"


def test_google_callback_missing_or_reused_state_redirects_to_sign_in(client, google_configuration):
    missing = client.get(
        "/api/v1/auth/google/callback",
        base_url="https://api.pesaguard.co.ke",
    )
    assert missing.status_code == 302
    assert missing.headers["Location"] == "https://app.pesaguard.co.ke/login?error=missing_state"

    _, parameters, cookie_data = _start_flow(client)
    state = parameters["state"][0]
    assert advanced._consume_google_oauth_state(state, cookie_data["nonce"]) == "/reports?q=recent"

    replayed = client.get(
        "/api/v1/auth/google/callback",
        query_string={"code": "authorization-code", "state": state},
        base_url="https://api.pesaguard.co.ke",
    )
    assert replayed.status_code == 302
    assert replayed.headers["Location"] == "https://app.pesaguard.co.ke/login?error=invalid_state"


def test_google_callback_code_exchange_failure_redirects_with_safe_reason(
    client, google_configuration, monkeypatch,
):
    _, parameters, _ = _start_flow(client)

    def fail_exchange(*_args, **_kwargs):
        raise advanced.requests.RequestException("upstream failure with no secrets")

    monkeypatch.setattr(advanced.requests, "post", fail_exchange)
    response = client.get(
        "/api/v1/auth/google/callback",
        query_string={"code": "authorization-code", "state": parameters["state"][0]},
        base_url="https://api.pesaguard.co.ke",
    )

    assert response.status_code == 302
    assert response.headers["Location"] == "https://app.pesaguard.co.ke/login?error=code_exchange_failed"
    assert response.headers["Cache-Control"] == "no-store"


def test_google_sign_in_reuses_existing_password_account_and_password_signup_cannot_duplicate(
    client,
    google_configuration,
    monkeypatch,
):
    email = f"shared-identity-{uuid.uuid4().hex}@example.test"
    tenant_id = f"tenant-{uuid.uuid4().hex}"
    user_id = f"user-{uuid.uuid4().hex}"
    google_subject = f"google-sub-{uuid.uuid4().hex}"
    password_hash = advanced._argon2_hash_password("StrongPassword!2026")

    with SessionLocal() as session:
        account = UserAccount(
            id=user_id,
            tenant_id=tenant_id,
            username=f"shared-{uuid.uuid4().hex[:10]}",
            email=email,
            password_hash=None,
            password_salt="argon2id",
            roles=["operator"],
            permissions=advanced.AuthRBAC._get_permissions_for_roles(["operator"]),
            attributes={
                "email_verified": True,
                "email_verified_at": datetime.now(UTC).isoformat(),
                "onboarding_completed": True,
                "failed_login_count": 0,
            },
            mfa_enabled=False,
            status="active",
        )
        session.add(account)
        session.add(UserIdentity(
            user_id=user_id,
            tenant_id=tenant_id,
            external_id=f"external-{uuid.uuid4().hex}",
            email=email,
            email_verified=True,
            email_verified_at=datetime.now(UTC),
            status="ACTIVE",
        ))
        session.add(PasswordCredential(
            credential_id=f"credential-{uuid.uuid4().hex}",
            user_id=user_id,
            tenant_id=tenant_id,
            password_hash=password_hash,
            algorithm="argon2id",
            parameters={},
            version=1,
            status="ACTIVE",
        ))
        session.commit()

    monkeypatch.setattr(
        advanced,
        "send_new_login_detected_email",
        lambda **_kwargs: SimpleNamespace(ok=True, message_id="security-message", error_code=None),
    )
    try:
        for _ in range(2):
            _, state_parameters, cookie_data = _start_flow(client)
            _mock_token_exchange(
                monkeypatch,
                _id_token(
                    nonce=cookie_data["nonce"],
                    email=email,
                    subject=google_subject,
                ),
            )
            response = client.get(
                "/api/v1/auth/google/callback",
                query_string={
                    "code": "authorization-code",
                    "state": state_parameters["state"][0],
                },
                base_url="https://api.pesaguard.co.ke",
                headers={"User-Agent": "PesaGuard identity-linking test"},
            )
            assert response.status_code == 302

        # Password registration must discover the account globally, even if
        # Google's account was provisioned in a different tenant namespace.
        registration = advanced._register_local_user({
            "username": f"duplicate-{uuid.uuid4().hex[:8]}",
            "email": email.upper(),
            "password": "StrongPassword!2026",
            "tenant_id": "default",
        })
        assert registration["error"] == "EMAIL_ALREADY_VERIFIED"

        with SessionLocal() as session:
            accounts = session.query(UserAccount).filter(
                advanced.func.lower(advanced.func.trim(UserAccount.email)) == email,
            ).all()
            assert len(accounts) == 1
            assert accounts[0].id == user_id
            assert accounts[0].google_sub == google_subject
            credentials = session.query(PasswordCredential).filter_by(
                user_id=user_id,
                tenant_id=tenant_id,
                status="ACTIVE",
            ).all()
            assert len(credentials) == 1
            assert credentials[0].password_hash == password_hash
            assert session.query(UserSession).filter_by(user_id=user_id).count() == 2
    finally:
        with SessionLocal() as session:
            session.query(UserSession).filter_by(user_id=user_id).delete(synchronize_session=False)
            session.query(PasswordCredential).filter_by(user_id=user_id).delete(synchronize_session=False)
            session.query(UserIdentity).filter_by(user_id=user_id).delete(synchronize_session=False)
            session.query(UserAccount).filter_by(id=user_id).delete(synchronize_session=False)
            session.commit()


@pytest.mark.parametrize(
    ("case", "expected_code"),
    [
        ("active", 200),
        ("inactive-workspace", 409),
        ("wrong-email", 403),
        ("already-started", 409),
    ],
)
def test_first_time_google_team_invitation_rebinds_only_an_eligible_account(
    client, google_configuration, monkeypatch, case, expected_code,
):
    import hashlib

    from fastapi.testclient import TestClient

    from models import Organization, OrganizationInvitation, OrganizationMembership
    from pesaguard_backend_pipeline.canonical_app import app as canonical_app
    from workspace_activation_fixtures import seed_provisioned_application

    # Flask's context-preserving test client would leak the previous request's
    # principal into ASGI's WSGI adapter. Production uses a fresh context.
    client.preserve_context = False
    suffix = uuid.uuid4().hex
    email = f"invitee-{suffix}@example.test"
    subject = f"google-invitee-{suffix}"
    organization_id = f"org-{suffix}"
    target_tenant = f"existing-workspace-{suffix}"
    invite_token = uuid.uuid4().hex
    monkeypatch.setattr(advanced, "_send_welcome_email_once", lambda *_: None)
    monkeypatch.setattr(advanced, "_send_login_detected_alert", lambda *_: None)
    _, state_parameters, cookie_data = _start_flow(client)
    _mock_token_exchange(monkeypatch, _id_token(nonce=cookie_data["nonce"], email=email, subject=subject))
    callback = client.get(
        "/api/v1/auth/google/callback",
        query_string={"code": "authorization-code", "state": state_parameters["state"][0]},
        base_url="https://api.pesaguard.co.ke",
    )
    assert callback.status_code == 302
    refresh_cookie = client.get_cookie("pesaguard_refresh_token", domain="pesaguard.co.ke")
    assert refresh_cookie is not None

    now = datetime.now(UTC)
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(google_sub=subject).one()
        account_id = account.id
        original_tenant = account.tenant_id
        if case == "already-started":
            account.attributes = {**account.attributes, "onboarding_current_step": "organization"}
        session.add(Organization(
            id=organization_id, tenant_id=target_tenant, name="Existing Workspace",
            slug=f"invited-{suffix}", owner_user_id=f"owner-{suffix}",
            status="pending_verification" if case == "inactive-workspace" else "active",
            settings={"activation": {"status": "ACTIVE", "activated_by_user_id": "staff-reviewer"}},
        ))
        if case != "inactive-workspace":
            seed_provisioned_application(session, target_tenant, organization_id, f"owner-{suffix}")
        session.add(OrganizationInvitation(
            id=f"invite-{suffix}", tenant_id=target_tenant, organization_id=organization_id,
            email="other@example.test" if case == "wrong-email" else email,
            role="read-only", invitation_type="team", purpose="TEAM_MEMBER",
            token_digest=hashlib.sha256(invite_token.encode()).hexdigest(),
            status="pending", invited_by_user_id=f"owner-{suffix}", expires_at=now + timedelta(hours=1),
        ))
        session.commit()

    with TestClient(canonical_app, base_url="https://api.pesaguard.co.ke") as api:
        api.cookies.set("pesaguard_refresh_token", refresh_cookie.value, domain=".pesaguard.co.ke")
        login = api.post("/api/v1/auth/refresh", json={})
        assert login.status_code == 200, login.json()
        old_token = login.json()["access_token"]
        accepted = api.post(
            "/api/v1/auth/invitations/accept",
            headers={"Authorization": f"Bearer {old_token}"},
            json={"token": invite_token},
        )
        assert accepted.status_code == expected_code, accepted.json()
        if case == "active":
            assert accepted.json()["session_rebind_required"] is True
            assert accepted.json().get("sign_in_required") is not True
            restored = api.post("/api/v1/auth/refresh", json={})
            assert restored.status_code == 200, restored.json()
            assert restored.json()["tenant_id"] == target_tenant
            assert restored.json()["onboarding_completed"] is True
            headers = {"Authorization": f"Bearer {restored.json()['access_token']}"}
            principal = advanced.AuthRBAC.verify_token(restored.json()["access_token"])
            assert principal is not None
            assert (principal.tenant_id, principal.user_id) == (target_tenant, account_id)
            with SessionLocal() as lookup:
                assert lookup.query(UserAccount).filter_by(tenant_id=target_tenant, id=account_id).first() is not None
            diagnostic_status = api.get("/api/v1/auth/onboarding", headers=headers)
            assert diagnostic_status.status_code == 200, diagnostic_status.json()
            access = api.get("/api/v1/auth/onboarding/access-resolution", headers=headers)
            assert access.status_code == 200, access.json()
            assert access.json()["code"] == "ACTIVE_MEMBERSHIP"
            status = api.get("/api/v1/auth/onboarding", headers=headers)
            assert status.json()["activation_status"] == "ACTIVE"
            assert "application" not in status.json()
            assert api.get(
                "/api/v1/auth/onboarding",
                headers={"Authorization": f"Bearer {old_token}"},
            ).status_code == 401, "the old-tenant token must stop working"
        else:
            assert not accepted.json().get("accepted")

    with SessionLocal() as session:
        account = session.get(UserAccount, account_id)
        invitation = session.get(OrganizationInvitation, f"invite-{suffix}")
        memberships = session.query(OrganizationMembership).filter_by(user_id=account_id).all()
        if case == "active":
            assert account.tenant_id == target_tenant
            assert account.roles == ["read-only"]
            assert invitation.status == "accepted"
            assert len(memberships) == 1 and memberships[0].organization_id == organization_id
            assert not session.query(UserSession).filter_by(
                user_id=account_id, tenant_id=original_tenant, active=True,
            ).first()
        else:
            assert account.tenant_id == original_tenant
            assert invitation.status == "pending"
            assert not memberships


def test_legacy_onboarding_completion_cannot_activate_an_unreviewed_workspace(client, monkeypatch):
    from models import Organization, OrganizationMembership

    suffix = uuid.uuid4().hex
    user_id, tenant_id, organization_id = f"owner-{suffix}", f"tenant-{suffix}", f"org-{suffix}"
    with SessionLocal() as session:
        session.add(UserAccount(
            id=user_id, tenant_id=tenant_id, username=user_id, email=f"{user_id}@example.test",
            roles=["operator"],
            attributes={
                "organization_id": organization_id,
                "email_verified": True,
                "onboarding_completed": False,
                "organization_verification": {"status": "verified"},
            },
        ))
        session.add(Organization(
            id=organization_id, tenant_id=tenant_id, name="Draft Workspace",
            slug=f"draft-{suffix}", owner_user_id=user_id, status="draft",
        ))
        session.commit()
    token = advanced.AuthRBAC.generate_token(
        user_id=user_id, username=user_id, tenant_id=tenant_id, roles=["operator"],
        email_verified=True, onboarding_completed=False,
    )
    headers = {"Authorization": f"Bearer {token}"}
    response = client.post(
        "/auth/onboarding/complete", headers=headers, json={"organization_id": organization_id},
    )
    assert response.status_code == 409
    assert response.get_json()["error"]["code"] == "application_submission_required"
    with SessionLocal() as session:
        assert session.get(Organization, organization_id).status == "draft"
        assert not session.query(OrganizationMembership).filter_by(user_id=user_id).first()


def test_failed_first_google_welcome_is_retried_but_not_resent_after_acceptance(
    client, google_configuration, monkeypatch,
):
    attempts = []

    def fake_welcome(**kwargs):
        attempts.append(kwargs)
        if len(attempts) == 1:
            return SimpleNamespace(ok=False, error_code="TEMPORARY_UNAVAILABLE")
        return SimpleNamespace(ok=True, message_id="mock-welcome-accepted", error_code=None)

    monkeypatch.setattr(advanced, "send_welcome_onboarding_email", fake_welcome)
    monkeypatch.setattr(advanced, "_send_login_detected_alert", lambda *_: None)
    suffix = uuid.uuid4().hex
    email, subject = f"google-retry-{suffix}@example.test", f"google-retry-{suffix}"
    for _ in range(3):
        _, state_parameters, cookie_data = _start_flow(client)
        _mock_token_exchange(monkeypatch, _id_token(nonce=cookie_data["nonce"], email=email, subject=subject))
        callback = client.get(
            "/api/v1/auth/google/callback",
            query_string={"code": "authorization-code", "state": state_parameters["state"][0]},
            base_url="https://api.pesaguard.co.ke",
        )
        assert callback.status_code == 302
        assert callback.headers["Location"] == "https://app.pesaguard.co.ke/onboarding?provider=google"
    assert len(attempts) == 2
    assert attempts[0]["user_id"] == attempts[1]["user_id"]
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(google_sub=subject).one()
        assert account.attributes.get("welcome_email_sent_at")
        assert not account.attributes.get("welcome_email_pending")


def _prepare_google_mfa_test_account(*, role="operator", factor=None):
    from models import MFAFactor, MFARecovery

    key = uuid.uuid4().hex
    account_id, tenant_id = f"google-mfa-user-{key}", f"google-mfa-tenant-{key}"
    email = f"{key}@example.test"
    if factor == "totp":
        factor_secret = "JBSWY3DPEHPK3PXP"
    elif factor == "recovery":
        factor_secret = uuid.uuid4().hex[:16].upper()
    else:
        factor_secret = None
    with SessionLocal() as session:
        session.add(UserAccount(
            id=account_id,
            tenant_id=tenant_id,
            username=key,
            email=email,
            roles=[role],
            status="active",
            mfa_enabled=factor is not None,
            attributes={"email_verified": True, "onboarding_completed": False},
        ))
        if factor == "totp":
            session.add(MFAFactor(
                tenant_id=tenant_id,
                user_id=account_id,
                factor_type="totp",
                status="active",
                secret_encrypted=advanced.encrypt_value(factor_secret),
            ))
        elif factor == "recovery":
            session.add(MFARecovery(
                tenant_id=tenant_id,
                user_id=account_id,
                code_hash=advanced._hash_recovery_code(factor_secret),
            ))
        session.commit()
    return account_id, email, f"google-subject-{key}", factor_secret


def _return_from_google(client, monkeypatch, email, subject):
    _, state_parameters, cookie_data = _start_flow(client)
    _mock_token_exchange(monkeypatch, _id_token(
        nonce=cookie_data["nonce"], email=email, subject=subject,
    ))
    return client.get(
        "/api/v1/auth/google/callback",
        query_string={"state": state_parameters["state"][0], "code": "test-authorization-code"},
        base_url="https://api.pesaguard.co.ke",
    )


@pytest.mark.parametrize("factor", ["totp", "recovery"])
def test_google_mfa_finishes_with_the_pre_existing_factor(
    client, google_configuration, monkeypatch, factor,
):
    account_id, email, subject, secret = _prepare_google_mfa_test_account(factor=factor)
    monkeypatch.setattr(advanced, "_send_login_detected_alert", lambda *_: None)
    callback = _return_from_google(client, monkeypatch, email, subject)
    assert callback.status_code == 302
    assert callback.headers["Location"] == "https://app.pesaguard.co.ke/mfa-challenge?provider=google"
    cookies = callback.headers.getlist("Set-Cookie")
    pending_cookie = next(item for item in cookies if item.startswith("pesaguard_google_mfa="))
    assert "HttpOnly" in pending_cookie and "Secure" in pending_cookie and "SameSite=Lax" in pending_cookie
    assert not any(value.startswith(("pesaguard_session=", "pesaguard_refresh_token=")) for value in cookies)
    with SessionLocal() as session:
        assert session.get(UserAccount, account_id).google_sub is None
        assert not session.query(UserSession).filter_by(user_id=account_id).count()

    base = "https://api.pesaguard.co.ke"
    status = client.get("/auth/google/mfa", base_url=base)
    assert status.status_code == 200
    assert status.get_json() == {"code_available": True, "webauthn_options": None}
    otp = advanced._totp_code(secret) if factor == "totp" else secret
    result = client.post(
        "/auth/google/mfa/verify", base_url=base,
        headers={"Origin": "https://app.pesaguard.co.ke"},
        json={"code": otp},
    )
    assert result.status_code == 200, result.get_json()
    data = result.get_json()
    assert data["user_id"] == account_id
    assert data["onboarding_completed"] is False
    assert data["redirect_to"] == "/onboarding?provider=google"
    result_cookies = result.headers.getlist("Set-Cookie")
    assert any(value.startswith("pesaguard_session=") for value in result_cookies)
    assert any(value.startswith("pesaguard_refresh_token=") for value in result_cookies)
    with SessionLocal() as session:
        assert session.get(UserAccount, account_id).google_sub == subject
        created = session.get(UserSession, data["session_id"])
        assert created.mfa_verified is True
        assert created.authentication_method == "google_oidc+mfa"
        assert session.query(UserSession).filter_by(user_id=account_id).count() == 1


def test_google_mfa_required_role_respects_required_enrollment(
    client, google_configuration, monkeypatch,
):
    monkeypatch.setenv("PESAGUARD_MFA_ADMIN_ENFORCED", "true")
    account_id, email, subject, _ = _prepare_google_mfa_test_account(role="admin")
    callback = _return_from_google(client, monkeypatch, email, subject)
    assert callback.status_code == 302
    assert parse_qs(urlparse(callback.headers["Location"]).query)["error"] == ["mfa_enrollment_required"]
    with SessionLocal() as session:
        assert session.get(UserAccount, account_id).google_sub is None
        assert not session.query(UserSession).filter_by(user_id=account_id).count()
@pytest.mark.parametrize("base", ["/auth/google", "/api/auth/google", "/api/v1/auth/google"])
@pytest.mark.parametrize("suffix", ["", "/callback", "/callback/"])
def test_google_is_disabled_by_default_even_with_previous_credentials(
    client, google_configuration, monkeypatch, base, suffix,
):
    monkeypatch.delenv("PESAGUARD_GOOGLE_SIGN_IN_ENABLED", raising=False)

    def forbidden(*_args, **_kwargs):
        pytest.fail("Disabled Google sign-in must not access OAuth state or contact Google")

    monkeypatch.setattr(advanced, "_consume_google_oauth_state", forbidden)
    monkeypatch.setattr(advanced.requests, "post", forbidden)
    response = client.get(base + suffix, query_string={"code": "ignored", "state": "ignored"},
                          base_url="https://api.pesaguard.co.ke")
    assert response.status_code == 302
    destination = urlparse(response.headers["Location"])
    assert destination.netloc == "app.pesaguard.co.ke"
    assert destination.path == "/login"
    assert parse_qs(destination.query) == {"error": ["google_sign_in_disabled"]}
    assert response.headers["Cache-Control"] == "no-store"
    cookies = response.headers.getlist("Set-Cookie")
    assert any(cookie.startswith("pesaguard_google_oauth=;") for cookie in cookies)
    assert not any(cookie.startswith(("pesaguard_session=", "pesaguard_refresh=")) for cookie in cookies)


def test_google_only_account_can_set_password_with_google_disabled(client, monkeypatch):
    monkeypatch.setenv("PESAGUARD_GOOGLE_SIGN_IN_ENABLED", "false")
    monkeypatch.setenv("PESAGUARD_APP_URL", "https://app.pesaguard.co.ke")
    uid = f"user-reset-{uuid.uuid4().hex}"
    tenant = f"tenant-reset-{uuid.uuid4().hex}"
    email = f"{uid}@example.test"
    with SessionLocal() as session:
        session.add(UserAccount(
            id=uid, tenant_id=tenant, username=email, email=email, google_sub=uid, status="active",
            attributes={"email_verified": True, "onboarding_completed": False},
        ))
        session.commit()
    sent = []
    accepted = SimpleNamespace(ok=True, message_id="mock-password-reset", error_code=None)
    monkeypatch.setattr(advanced, "send_password_reset_email", lambda **payload: sent.append(payload) or accepted)
    monkeypatch.setattr(advanced, "send_password_changed_email", lambda **_payload: accepted)
    monkeypatch.setattr(advanced, "send_new_login_detected_email", lambda **_payload: accepted)
    assert client.post("/auth/forgot-password", json={"email": email}).status_code == 202
    assert len(sent) == 1 and sent[0]["to"] == email
    token = parse_qs(urlparse(sent[0]["reset_url"]).query)["token"][0]
    password = "Swallow-Redwood-490!Opal"
    assert client.post("/auth/reset-password", json={"token": token, "new_password": password}).status_code == 200
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email).one()
        assert (account.id, account.tenant_id, account.google_sub) == (uid, tenant, uid)
        assert session.query(PasswordCredential).filter_by(
            user_id=uid, tenant_id=tenant, status="ACTIVE",
        ).count() == 1
    signed_in = client.post("/auth/login", json={"email": email, "password": password, "tenant_id": tenant})
    assert signed_in.status_code == 200
    assert signed_in.get_json()["user_id"] == uid
