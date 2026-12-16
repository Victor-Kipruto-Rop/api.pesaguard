from __future__ import annotations

from datetime import UTC, datetime, timedelta
import hashlib
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse
import uuid

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
import pytest

import app_4_advanced_features as advanced
from action_audit import ActionAuditEntry
from pesaguard.modules.identity.google_oidc import verify_google_id_token
from app_4_advanced_features import SessionLocal, app
from models import PasswordCredential, UserAccount, UserIdentity, UserSession
from models import GoogleOAuthState
from pesaguard_backend_pipeline.data_protection import decrypt_value
from pesaguard_backend_pipeline.communications.models import CommunicationOtpChallenge


_SIGNING_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_OTHER_SIGNING_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_CLIENT_ID = "google-client-id"
_REDIRECT_URI = "https://api.pesaguard.co.ke/api/v1/auth/google/callback"


class _TestJwksClient:
    def __init__(self, signing_key):
        self.signing_key = signing_key

    def get_signing_key_from_jwt(self, _token):
        return SimpleNamespace(key=self.signing_key.public_key())


def test_invalid_google_token_is_rejected_before_fetching_signing_keys():
    jwks_calls = []

    with pytest.raises(advanced.GoogleOIDCError) as error:
        verify_google_id_token(
            "not-a-jwt",
            _CLIENT_ID,
            lambda: jwks_calls.append(True),
        )

    assert error.value.code == "OAUTH_TOKEN_INVALID"
    assert not jwks_calls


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
    monkeypatch.setenv("PESAGUARD_COOKIE_DOMAIN", ".pesaguard.co.ke")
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


def _start_flow(client, *, next_path="/reports?q=recent", intent="register", terms_accepted=True):
    response = client.get(
        "/api/v1/auth/google",
        query_string={
            "next": next_path,
            "intent": intent,
            "terms_accepted": "true" if terms_accepted else "false",
        },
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


def test_google_registration_requires_terms_acceptance(client, google_configuration):
    response = client.get(
        "/api/v1/auth/google",
        query_string={"next": "/dashboard", "intent": "register", "terms_accepted": "false"},
        base_url="https://api.pesaguard.co.ke",
    )

    assert response.status_code == 400
    assert response.get_json()["error"] == "TERMS_ACCEPTANCE_REQUIRED"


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
    assert parameters["code_challenge_method"] == ["S256"]
    assert parameters["code_challenge"]
    assert parameters["scope"] == ["openid email profile"]
    assert cookie_data["state"] == parameters["state"][0]
    with SessionLocal() as session:
        state_record = session.get(
            GoogleOAuthState,
            hashlib.sha256(cookie_data["state"].encode("utf-8")).hexdigest(),
        )
        assert state_record.intent == "register"
        assert decrypt_value(state_record.pkce_verifier)
    assert len(cookie_data["nonce"]) >= 32
    cookie = next(value for value in response.headers.getlist("Set-Cookie") if value.startswith("pesaguard_google_oauth="))
    assert "Max-Age=600" in cookie
    assert "HttpOnly" in cookie
    assert "Secure" in cookie
    assert "SameSite=Lax" in cookie


def test_google_account_link_start_requires_an_authenticated_session(client, google_configuration):
    response = client.post(
        "/api/v1/auth/google/link",
        base_url="https://api.pesaguard.co.ke",
    )

    assert response.status_code in {401, 403}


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
    assert response.headers["Location"] == "https://app.pesaguard.co.ke/register?error=OAUTH_CANCELLED"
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
    assert state_mismatch.headers["Location"] == "https://app.pesaguard.co.ke/login?error=OAUTH_STATE_INVALID"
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
    assert nonce_mismatch.headers["Location"] == "https://app.pesaguard.co.ke/register?error=OAUTH_NONCE_INVALID"


@pytest.mark.parametrize(
    ("token_options", "expected_code"),
    [
        ({"signing_key": _OTHER_SIGNING_KEY}, "OAUTH_TOKEN_INVALID"),
        ({"expires_at": int((datetime.now(UTC) - timedelta(minutes=1)).timestamp())}, "OAUTH_TOKEN_EXPIRED"),
        ({"audience": "another-google-client"}, "OAUTH_TOKEN_INVALID"),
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
    exchange_calls = _mock_token_exchange(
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
    assert response.headers["Location"] == "https://app.pesaguard.co.ke/onboarding"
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
    with SessionLocal() as session:
        state_record = session.get(
            GoogleOAuthState,
            hashlib.sha256(cookie_data["state"].encode("utf-8")).hexdigest(),
        )
        assert exchange_calls[0][1]["data"]["code_verifier"] == decrypt_value(state_record.pkce_verifier)
    assert alerts[0]["ip_address"] == "203.0.113.25"
    assert alerts[0]["country"] == "KE"
    assert "Chrome" in alerts[0]["device"]
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email).one()
        assert len(account.tenant_id) == 8
        assert account.tenant_id.startswith("TD")
        assert account.tenant_id[2:].isdigit()
        assert account.roles == ["owner"]
        assert "manage:settings" in account.permissions
        assert "manage:all_tenants" not in account.permissions
        assert account.attributes["email_verified"] is True
        assert account.attributes["onboarding_completed"] is False
        assert account.attributes["welcome_email_sent_at"]
        assert account.attributes["welcomeEmailSentAt"]
        assert account.google_sub
        user_session = session.query(UserSession).filter_by(user_id=account.id).one()
        assert user_session.authentication_method == "google_oidc"
        assert user_session.active is True
        success_event = session.query(ActionAuditEntry).filter_by(
            action="login.succeeded",
            resource_id=account.id,
        ).one()
        assert success_event.actor_authentication_method == "google_oidc"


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


def test_google_registration_does_not_link_password_account_but_authenticated_linking_does(
    client,
    google_configuration,
    monkeypatch,
):
    email = f"local-{uuid.uuid4().hex}@example.test"
    tenant_id = f"google-link-{uuid.uuid4().hex[:8]}"
    user_id = f"user_{uuid.uuid4().hex}"
    subject = f"linked-{uuid.uuid4().hex}"
    with SessionLocal() as session:
        session.add(UserAccount(
            id=user_id,
            tenant_id=tenant_id,
            username="local-user",
            email=email,
            password_hash="existing-password-hash",
            roles=["operator"],
            permissions=[],
            attributes={"email_verified": True, "onboarding_completed": False},
            status="active",
        ))
        session.commit()

    _, state_parameters, cookie_data = _start_flow(client, intent="register")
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
    assert response.headers["Location"] == "https://app.pesaguard.co.ke/register?error=ACCOUNT_ALREADY_EXISTS"
    with SessionLocal() as session:
        account = session.get(UserAccount, user_id)
        assert account.google_sub is None
        assert account.password_hash == "existing-password-hash"
        assert session.query(UserSession).filter_by(user_id=user_id).count() == 0

    from pesaguard.modules.identity.google_oauth_accounts import link_google_account
    linked = link_google_account(
        SessionLocal,
        {
            "iss": "https://accounts.google.com",
            "sub": subject,
            "email": email,
            "email_verified": True,
        },
        now=datetime.now(UTC),
        user_agent="test-agent",
        ip_address="127.0.0.1",
        location_info={},
        intent="link",
        link_user_id=user_id,
        link_tenant_id=tenant_id,
    )
    assert linked.account.id == user_id
    assert linked.account.google_issuer == "https://accounts.google.com"
    with SessionLocal() as session:
        account = session.get(UserAccount, user_id)
        assert account.google_issuer == "https://accounts.google.com"
        assert account.google_sub == subject
        assert account.password_hash == "existing-password-hash"
        assert session.query(UserSession).filter_by(user_id=user_id).count() == 1


def test_google_login_never_creates_an_account(client, google_configuration, monkeypatch):
    email = f"missing-{uuid.uuid4().hex}@example.test"
    _, state_parameters, cookie_data = _start_flow(client, intent="login")
    _mock_token_exchange(
        monkeypatch,
        _id_token(nonce=cookie_data["nonce"], email=email, subject=f"sub-{uuid.uuid4().hex}"),
    )
    response = client.get(
        "/api/v1/auth/google/callback",
        query_string={"code": "authorization-code", "state": state_parameters["state"][0]},
        base_url="https://api.pesaguard.co.ke",
    )
    assert response.status_code == 302
    assert response.headers["Location"] == "https://app.pesaguard.co.ke/login?error=ACCOUNT_NOT_FOUND"
    with SessionLocal() as session:
        assert session.query(UserAccount).filter_by(canonical_email=email).count() == 0


@pytest.mark.parametrize(
    ("account_status", "expected_error"),
    [
        ("suspended", "ACCOUNT_SUSPENDED"),
        ("disabled", "ACCOUNT_DISABLED"),
        ("locked", "ACCOUNT_LOCKED"),
    ],
)
def test_google_login_denial_for_blocked_accounts_is_audited(
    client,
    google_configuration,
    monkeypatch,
    account_status,
    expected_error,
):
    email = f"google-blocked-{uuid.uuid4().hex}@example.test"
    tenant_id = f"google-blocked-{uuid.uuid4().hex[:8]}"
    user_id = f"user_{uuid.uuid4().hex}"
    subject = f"google-blocked-{uuid.uuid4().hex}"
    with SessionLocal() as session:
        session.add(UserAccount(
            id=user_id,
            tenant_id=tenant_id,
            username="google-blocked-user",
            email=email,
            google_issuer="https://accounts.google.com",
            google_sub=subject,
            roles=["operator"],
            permissions=[],
            attributes={"email_verified": True, "onboarding_completed": True},
            status=account_status,
        ))
        session.commit()

    _, state_parameters, cookie_data = _start_flow(client, intent="login")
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
    assert f"error={expected_error}" in response.headers["Location"]
    with SessionLocal() as session:
        assert session.query(UserSession).filter_by(user_id=user_id, active=True).count() == 0
        failure_event = session.query(ActionAuditEntry).filter_by(
            action="login.failed",
            resource_id=user_id,
        ).one()
        assert failure_event.actor_authentication_method == "google_oidc"
        assert failure_event.outcome == "denied"


def test_google_login_for_existing_unlinked_password_account_explains_account_linking(
    client,
    google_configuration,
    monkeypatch,
):
    email = f"unlinked-{uuid.uuid4().hex}@example.test"
    user_id = f"user_{uuid.uuid4().hex}"
    subject = f"unlinked-{uuid.uuid4().hex}"
    with SessionLocal() as session:
        session.add(UserAccount(
            id=user_id,
            tenant_id="default",
            username="existing-password-user",
            email=email,
            password_hash="existing-password-hash",
            roles=["operator"],
            permissions=[],
            attributes={"email_verified": True, "onboarding_completed": False},
            status="active",
        ))
        session.commit()

    _, state_parameters, cookie_data = _start_flow(client, intent="login")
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
    assert response.headers["Location"] == "https://app.pesaguard.co.ke/login?error=ACCOUNT_ALREADY_EXISTS"
    with SessionLocal() as session:
        account = session.get(UserAccount, user_id)
        assert account.google_sub is None
        assert account.password_hash == "existing-password-hash"
        assert session.query(UserSession).filter_by(user_id=user_id).count() == 0


def test_concurrent_google_registration_creates_one_canonical_account_and_identity():
    from pesaguard.modules.identity.google_oauth_accounts import link_google_account
    from pesaguard.modules.identity.google_oidc import GoogleOIDCError

    email = f"concurrent-{uuid.uuid4().hex}@example.test"
    subject = f"concurrent-sub-{uuid.uuid4().hex}"
    claims = {
        "iss": "https://accounts.google.com",
        "sub": subject,
        "email": email,
        "email_verified": True,
    }
    barrier = Barrier(2)

    def register():
        barrier.wait(timeout=5)
        try:
            result = link_google_account(
                SessionLocal,
                claims,
                now=datetime.now(UTC),
                user_agent="concurrency-test",
                ip_address="127.0.0.1",
                location_info={},
                intent="register",
                terms_accepted=True,
            )
            return result.account.id
        except GoogleOIDCError as error:
            return error.code

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(lambda _index: register(), range(2)))

    with SessionLocal() as session:
        accounts = session.query(UserAccount).filter_by(canonical_email=email).all()
        identities = [account for account in accounts if account.google_issuer and account.google_sub == subject]
        assert len(accounts) == 1
        assert len(identities) == 1
        assert outcomes.count(accounts[0].id) >= 1


@pytest.mark.parametrize(
    ("mfa_enabled", "policy_enforced"),
    [
        (True, False),
        (False, True),
    ],
)
def test_google_sign_in_allows_optional_enrollment_and_challenges_enrolled_accounts(
    client,
    google_configuration,
    monkeypatch,
    mfa_enabled,
    policy_enforced,
):
    email = f"mfa-user-{uuid.uuid4().hex}@example.test"
    tenant_id = f"google-mfa-{uuid.uuid4().hex[:8]}"
    user_id = f"user_{uuid.uuid4().hex}"
    subject = f"mfa-linked-{uuid.uuid4().hex}"
    monkeypatch.setenv("PESAGUARD_MFA_ADMIN_ENFORCED", "1" if policy_enforced else "0")
    if policy_enforced:
        monkeypatch.setenv(
            "PESAGUARD_MFA_POLICY",
            '{"required_for_roles":["operator"]}',
        )
    login_alerts = []
    monkeypatch.setattr(
        advanced,
        "send_new_login_detected_email",
        lambda **kwargs: (
            login_alerts.append(kwargs)
            or SimpleNamespace(ok=True, message_id="security-message", error_code=None)
        ),
    )
    delivered_codes = []
    monkeypatch.setattr(
        advanced,
        "send_login_security_otp_email",
        lambda **kwargs: (
            delivered_codes.append(kwargs["code"])
            or SimpleNamespace(ok=True, message_id="login-otp", error_code=None)
        ),
    )
    with SessionLocal() as session:
        session.add(UserAccount(
            id=user_id,
            tenant_id=tenant_id,
            username="mfa-user",
            email=email,
            google_issuer="https://accounts.google.com",
            google_sub=subject,
            roles=["operator"],
            permissions=[],
            attributes={"email_verified": True, "onboarding_completed": True},
            mfa_enabled=mfa_enabled,
            status="active",
        ))
        session.commit()

    _, state_parameters, cookie_data = _start_flow(client, intent="login")
    _mock_token_exchange(
        monkeypatch,
        _id_token(
            nonce=cookie_data["nonce"],
            email=email,
            subject=subject,
        ),
    )
    response = client.get(
        "/api/v1/auth/google/callback",
        query_string={"code": "authorization-code", "state": state_parameters["state"][0]},
        base_url="https://api.pesaguard.co.ke",
    )

    assert response.status_code == 302
    with SessionLocal() as session:
        account = session.get(UserAccount, user_id)
        assert account is not None
        sessions = session.query(UserSession).filter_by(user_id=user_id).all()
        challenges = session.query(CommunicationOtpChallenge).filter_by(
            tenant_id=tenant_id,
            purpose="login_mfa",
        ).all()

    if not mfa_enabled:
        assert response.headers["Location"] == "https://app.pesaguard.co.ke/reports?q=recent"
        assert len(login_alerts) == 1
        assert login_alerts[0]["to"] == email
        assert account.google_sub == subject
        assert len(sessions) == 1
        assert challenges == []
        assert delivered_codes == []
        assert any(
            value.startswith("pesaguard_session=")
            for value in response.headers.getlist("Set-Cookie")
        )
        with SessionLocal() as session:
            success_event = session.query(ActionAuditEntry).filter_by(
                action="login.succeeded",
                resource_id=user_id,
            ).one()
            assert success_event.actor_authentication_method == "google_oidc"
        return

    assert login_alerts == []
    assert response.headers["Location"].startswith("https://app.pesaguard.co.ke/mfa-challenge?")
    assert account.google_sub == subject
    assert sessions == []
    assert len(challenges) == 1
    assert delivered_codes and len(delivered_codes[0]) == 6
    assert not any(
        value.startswith("pesaguard_session=") or value.startswith("pesaguard_refresh_token=")
        for value in response.headers.getlist("Set-Cookie")
    )
    callback_params = parse_qs(urlparse(response.headers["Location"]).query)
    challenge_id = callback_params["challenge_id"][0]
    cross_tenant_resend = client.post(
        "/auth/login/email-otp/resend",
        json={"challenge_id": challenge_id, "tenant_id": f"{tenant_id}-other"},
        base_url="https://api.pesaguard.co.ke",
    )
    assert cross_tenant_resend.status_code == 400
    assert cross_tenant_resend.get_json()["error"]["code"] == "invalid_login_challenge"
    assert len(delivered_codes) == 1
    with SessionLocal() as session:
        challenge = session.query(CommunicationOtpChallenge).filter_by(id=challenge_id).one()
        challenge.last_sent_at = datetime.now(UTC) - timedelta(seconds=61)
        session.commit()

    resend = client.post(
        "/auth/login/email-otp/resend",
        json={"challenge_id": challenge_id, "tenant_id": tenant_id},
        base_url="https://api.pesaguard.co.ke",
    )
    assert resend.status_code == 403
    assert resend.get_json()["error"] == "login_email_mfa_required"
    resent = resend.get_json()
    assert resent["login_challenge_id"] != challenge_id
    assert len(delivered_codes) == 2

    verified = client.post(
        "/auth/login/email-otp/verify",
        json={
            "challenge_id": resent["login_challenge_id"],
            "tenant_id": tenant_id,
            "code": delivered_codes[-1],
        },
        base_url="https://api.pesaguard.co.ke",
    )
    assert verified.status_code == 200
    assert verified.get_json()["redirectTo"] == "/reports?q=recent"
    with SessionLocal() as session:
        created_session = session.query(UserSession).filter_by(user_id=user_id, active=True).one()
        assert created_session.authentication_method == "google_oidc+email_otp"
        assert created_session.mfa_verified is True
        success_event = session.query(ActionAuditEntry).filter_by(
            action="login.succeeded",
            resource_id=user_id,
        ).one()
        assert success_event.actor_authentication_method == "google_oidc+email_otp"


def test_google_mfa_completion_rechecks_account_status(client, google_configuration, monkeypatch):
    email = f"google-status-{uuid.uuid4().hex}@example.test"
    tenant_id = f"google-status-{uuid.uuid4().hex[:8]}"
    user_id = f"user_{uuid.uuid4().hex}"
    subject = f"google-status-{uuid.uuid4().hex}"
    delivered_codes = []
    monkeypatch.setattr(
        advanced,
        "send_login_security_otp_email",
        lambda **kwargs: (
            delivered_codes.append(kwargs["code"])
            or SimpleNamespace(ok=True, message_id="login-otp", error_code=None)
        ),
    )
    with SessionLocal() as session:
        session.add(UserAccount(
            id=user_id,
            tenant_id=tenant_id,
            username="google-status-user",
            email=email,
            google_issuer="https://accounts.google.com",
            google_sub=subject,
            roles=["operator"],
            permissions=[],
            attributes={"email_verified": True, "onboarding_completed": True},
            mfa_enabled=True,
            status="active",
        ))
        session.commit()

    _, state_parameters, cookie_data = _start_flow(client, intent="login")
    _mock_token_exchange(
        monkeypatch,
        _id_token(nonce=cookie_data["nonce"], email=email, subject=subject),
    )
    callback = client.get(
        "/api/v1/auth/google/callback",
        query_string={"code": "authorization-code", "state": state_parameters["state"][0]},
        base_url="https://api.pesaguard.co.ke",
    )
    assert callback.status_code == 302
    assert delivered_codes
    challenge_id = parse_qs(urlparse(callback.headers["Location"]).query)["challenge_id"][0]
    with SessionLocal() as session:
        account = session.get(UserAccount, user_id)
        account.status = "suspended"
        session.commit()

    verified = client.post(
        "/auth/login/email-otp/verify",
        json={
            "challenge_id": challenge_id,
            "tenant_id": tenant_id,
            "code": delivered_codes[0],
        },
        base_url="https://api.pesaguard.co.ke",
    )
    assert verified.status_code == 403
    assert verified.get_json()["error"] == "account_suspended"
    with SessionLocal() as session:
        assert session.query(UserSession).filter_by(user_id=user_id, active=True).count() == 0


def test_unverified_google_email_is_rejected(client, google_configuration, monkeypatch):
    _, state_parameters, cookie_data = _start_flow(client, intent="register")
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
    assert response.headers["Location"] == "https://app.pesaguard.co.ke/register?error=GOOGLE_EMAIL_UNVERIFIED"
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
    assert advanced._consume_google_oauth_state(state, cookie_data["nonce"]).next_path == "/reports?q=recent"

    replayed = client.get(
        "/api/v1/auth/google/callback",
        query_string={"code": "authorization-code", "state": state},
        base_url="https://api.pesaguard.co.ke",
    )
    assert replayed.status_code == 302
    assert replayed.headers["Location"] == "https://app.pesaguard.co.ke/login?error=OAUTH_STATE_INVALID"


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
    assert response.headers["Location"] == "https://app.pesaguard.co.ke/register?error=OAUTH_PROVIDER_UNAVAILABLE"
    assert response.headers["Cache-Control"] == "no-store"


def test_google_sign_in_does_not_link_existing_password_account_or_duplicate_it(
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
            assert response.headers["Location"] == "https://app.pesaguard.co.ke/register?error=ACCOUNT_ALREADY_EXISTS"

        # Password registration must discover the account globally, even if
        # Google's account was provisioned in a different tenant namespace.
        registration = advanced._register_local_user({
            "username": f"duplicate-{uuid.uuid4().hex[:8]}",
            "email": email.upper(),
            "password": "StrongPassword!2026",
            "terms_accepted": True,
        })
        assert registration["error"] == "EMAIL_ALREADY_VERIFIED"

        with SessionLocal() as session:
            accounts = session.query(UserAccount).filter(
                advanced.func.lower(advanced.func.trim(UserAccount.email)) == email,
            ).all()
            assert len(accounts) == 1
            assert accounts[0].id == user_id
            assert accounts[0].google_sub is None
            credentials = session.query(PasswordCredential).filter_by(
                user_id=user_id,
                tenant_id=tenant_id,
                status="ACTIVE",
            ).all()
            assert len(credentials) == 1
            assert credentials[0].password_hash == password_hash
            assert session.query(UserSession).filter_by(user_id=user_id).count() == 0
    finally:
        with SessionLocal() as session:
            session.query(UserSession).filter_by(user_id=user_id).delete(synchronize_session=False)
            session.query(PasswordCredential).filter_by(user_id=user_id).delete(synchronize_session=False)
            session.query(UserIdentity).filter_by(user_id=user_id).delete(synchronize_session=False)
            session.query(UserAccount).filter_by(id=user_id).delete(synchronize_session=False)
            session.commit()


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
    monkeypatch.setattr(advanced, "_send_password_changed_alert", lambda *_args, **_kwargs: None)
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
