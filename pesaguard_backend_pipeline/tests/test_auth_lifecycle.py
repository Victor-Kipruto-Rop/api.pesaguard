import base64
import re
import pytest
import uuid
from datetime import datetime, timedelta, timezone
from io import BytesIO

import app_4_advanced_features as advanced_features
import service_registry
from app_4_advanced_features import app, SessionLocal, _totp_code
from auth_rbac import AuthenticationUnavailable, AuthRBAC, RefreshTokenRecord
from resend_email import ResendEmailClient
from models import (
    Organization,
    OrganizationMembership,
    OrganizationVerificationCase,
    OrganizationVerificationCheck,
    OrganizationVerificationReview,
    OnboardingVerificationJob,
    OnboardingVerificationReview,
    PaymentProvider,
    PasswordCredential,
    PasswordHistory,
    PasswordlessChallenge,
    PasswordResetState,
    UserAccount,
    UserIdentity,
    UserSession,
)
from test_config import post_public_registration


@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as client:
        yield client


@pytest.fixture(autouse=True)
def distributed_auth_rate_limiter(monkeypatch):
    import rate_limiter

    class TestDistributedLimiter:
        def __init__(self):
            self.limiter = rate_limiter.TokenBucketRateLimiter()

        def is_allowed(self, client_id, endpoint, max_per_minute, tokens_required=1):
            self.limiter.set_limits(max_per_minute)
            return self.limiter.is_allowed(client_id, endpoint, tokens_required)

        def reset(self, client_id, endpoint):
            self.limiter.reset(client_id, endpoint)

    limiter = TestDistributedLimiter()
    monkeypatch.setattr(rate_limiter, "ENABLE_REDIS_RATE_LIMITING", True)
    monkeypatch.setattr(rate_limiter, "get_redis_limiter", lambda: limiter)
    return limiter


def _clean_user_email(email: str, tenant_id: str = "test-tenant"):
    with SessionLocal() as session:
        session.query(UserIdentity).filter_by(email=email, tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).delete(synchronize_session=False)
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


# runtime_environment() raises when two aliases disagree (a deliberate fail-loud
# guard for production config). Ambient shells/CI export FLASK_ENV or ENVIRONMENT,
# so a test that pins exactly one alias must clear the siblings first or the
# conflict check fires before the behavior under test runs.
_ENVIRONMENT_ALIASES = ("PESAGUARD_ENVIRONMENT", "PESAGUARD_ENV", "ENVIRONMENT", "FLASK_ENV")


def _set_environment(monkeypatch, value: str) -> None:
    for name in _ENVIRONMENT_ALIASES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", value)


def test_webauthn_production_requires_explicit_https_origin(monkeypatch):
    _set_environment(monkeypatch, "production")
    monkeypatch.delenv("PESAGUARD_WEBAUTHN_ORIGIN", raising=False)

    with app.test_request_context(base_url="https://untrusted.example"):
        with pytest.raises(ValueError, match="must be configured in production"):
            advanced_features._webauthn_settings()


def test_webauthn_uses_configured_origin_and_rp_id(monkeypatch):
    _set_environment(monkeypatch, "production")
    monkeypatch.setenv("PESAGUARD_WEBAUTHN_ORIGIN", "https://developers.example.com")
    monkeypatch.setenv("PESAGUARD_WEBAUTHN_RP_ID", "example.com")
    monkeypatch.setenv("PESAGUARD_WEBAUTHN_RP_NAME", "PesaGuard Portal")

    with app.test_request_context(base_url="https://attacker.example"):
        assert advanced_features._webauthn_settings() == (
            "example.com",
            "PesaGuard Portal",
            "https://developers.example.com",
        )


def test_webauthn_rejects_http_origin_in_production(monkeypatch):
    _set_environment(monkeypatch, "production")
    monkeypatch.setenv("PESAGUARD_WEBAUTHN_ORIGIN", "http://developers.example.com")
    monkeypatch.setenv("PESAGUARD_WEBAUTHN_RP_ID", "example.com")

    with app.test_request_context(base_url="https://developers.example.com"):
        with pytest.raises(ValueError, match="must use HTTPS"):
            advanced_features._webauthn_settings()


def test_register_verify_and_login(client):
    email = "newuser@example.com"
    tenant_id = "test-tenant"
    _clean_user_email(email, tenant_id)
    registration = post_public_registration(
        client,
        app,
        {
            "username": "newuser",
            "email": email,
            "password": "StrongPass123!",
            "tenant_id": tenant_id,
            "first_name": "New",
            "last_name": "User",
            "display_name": "New User",
            "phone": "+254700000001",
        },
    )
    assert registration.status_code == 201, registration.get_data(as_text=True)
    payload = registration.get_json()
    assert payload["user"]["username"] == "newuser"
    assert "verification_token" in payload
    tenant_id = payload["user"]["tenant_id"]
    verify_response = client.post(
        "/auth/verify-email",
        json={"email": email, "token": payload["verification_token"], "tenant_id": tenant_id},
    )
    assert verify_response.status_code == 200, verify_response.get_data(as_text=True)
    with SessionLocal() as session:
        identity = session.query(UserIdentity).filter_by(email=email, tenant_id=tenant_id).one()
        assert identity.external_id
        assert identity.email_verified is True
        assert identity.email_verified_at is not None
        assert identity.first_name == "New"
        assert identity.last_name == "User"
        assert identity.display_name == "New User"
        assert identity.phone == "+254700000001"
        assert identity.status == "ACTIVE"

    login_response = _login_and_verify_email_otp(
        client,
        {"username": email, "password": "StrongPass123!", "tenant_id": tenant_id, "device_id": "device-verify"},
    )
    assert login_response.status_code == 200, login_response.get_data(as_text=True)
    body = login_response.get_json()
    assert body["access_token"]
    assert body["refresh_token"]
    assert body["expires_in"] <= 15 * 60

    with SessionLocal() as session:
        session_record = session.query(UserSession).filter_by(user_id=body["user"]["id"], tenant_id=tenant_id).first()
        assert session_record is not None
        identity = session.query(UserIdentity).filter_by(user_id=body["user"]["id"], tenant_id=tenant_id).one()
        assert identity.last_login_at is not None
        assert identity.last_activity_at is not None

    _clean_user_email(email, tenant_id)


def test_public_registration_assigns_distinct_tenants_and_login_resolves_them(client, monkeypatch):
    _set_environment(monkeypatch, "test")
    monkeypatch.setitem(app.config, "PUBLIC_REGISTRATION_TENANT_ID", "registration-platform")
    accounts = [
        (f"tenant-isolation-{uuid.uuid4().hex}@example.com", "StrongPass123!"),
        (f"tenant-isolation-{uuid.uuid4().hex}@example.com", "StrongPass123!"),
    ]
    registrations = []
    for email, password in accounts:
        response = client.post(
            "/auth/register",
            json={
                "username": email,
                "email": email,
                "password": password,
                "display_name": "Tenant Owner",
                "terms_accepted": True,
            },
        )
        assert response.status_code == 201, response.get_data(as_text=True)
        registrations.append(response.get_json())

    tenant_ids = [registration["user"]["tenant_id"] for registration in registrations]
    assert len(set(tenant_ids)) == 2
    assert all(tenant_id != "registration-platform" for tenant_id in tenant_ids)

    for (email, password), registration in zip(accounts, registrations):
        verification = client.post(
            "/auth/verify-email",
            json={
                "email": email,
                "token": registration["verification_token"],
            },
        )
        assert verification.status_code == 200, verification.get_data(as_text=True)
        login = _login_and_verify_email_otp(client, {"username": email, "password": password})
        assert login.status_code == 200, login.get_data(as_text=True)
        assert login.get_json()["tenant_id"] == registration["user"]["tenant_id"]
        _clean_user_email(email, registration["user"]["tenant_id"])
def test_email_verification_locks_after_five_invalid_codes(client):
    email = f"verification-lock-{uuid.uuid4().hex}@example.com"
    tenant_id = f"verification-lock-{uuid.uuid4().hex[:8]}"
    registration = post_public_registration(
        client,
        app,
        {"username": email.split("@", 1)[0], "email": email, "password": "StrongPass123!", "tenant_id": tenant_id},
    )
    assert registration.status_code == 201, registration.get_data(as_text=True)
    tenant_id = registration.get_json()["user"]["tenant_id"]
    issued_token = registration.get_json()["verification_token"]

    try:
        for attempt in range(4):
            response = client.post(
                "/auth/verify-email",
                json={"email": email, "token": f"wrong-{attempt}", "tenant_id": tenant_id},
            )
            assert response.status_code == 400
            assert response.get_json()["error"] == "invalid_verification_token"

        locked = client.post(
            "/auth/verify-email",
            json={"email": email, "token": "incorrect-code", "tenant_id": tenant_id},
        )
        assert locked.status_code == 429
        assert locked.get_json()["error"] == "email_verification_locked"
        assert locked.get_json()["retry_after"] == 900
        assert locked.headers["Retry-After"] == "900"

        correct_while_locked = client.post(
            "/auth/verify-email",
            json={"email": email, "token": issued_token, "tenant_id": tenant_id},
        )
        assert correct_while_locked.status_code == 429

        blocked_resend = client.post(
            "/auth/verify-email/resend",
            json={"email": email, "tenant_id": tenant_id},
        )
        assert blocked_resend.status_code == 202
        assert "verification_token" not in blocked_resend.get_json()

        with SessionLocal() as session:
            account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
            attributes = dict(account.attributes or {})
            attributes["email_verification_locked_until"] = (
                datetime.now(timezone.utc) - timedelta(seconds=1)
            ).isoformat()
            account.attributes = attributes
            session.commit()

        resent = client.post(
            "/auth/verify-email/resend",
            json={"email": email, "tenant_id": tenant_id},
        )
        assert resent.status_code == 202
        fresh_token = resent.get_json()["verification_token"]
        verified = client.post(
            "/auth/verify-email",
            json={"email": email, "token": fresh_token, "tenant_id": tenant_id},
        )
        assert verified.status_code == 200
        assert verified.get_json()["access_token"]
    finally:
        _clean_user_email(email, tenant_id)


def test_email_verification_reports_expired_code(client):
    email = f"verification-expired-{uuid.uuid4().hex}@example.com"
    tenant_id = f"verification-expired-{uuid.uuid4().hex[:8]}"
    registration = post_public_registration(
        client,
        app,
        {"username": email.split("@", 1)[0], "email": email, "password": "StrongPass123!", "tenant_id": tenant_id},
    )
    assert registration.status_code == 201, registration.get_data(as_text=True)
    tenant_id = registration.get_json()["user"]["tenant_id"]
    issued_token = registration.get_json()["verification_token"]

    try:
        with SessionLocal() as session:
            account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
            challenge = session.query(PasswordlessChallenge).filter_by(
                user_id=account.id,
                tenant_id=tenant_id,
                status="pending",
            ).one()
            challenge.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
            session.commit()

        expired = client.post(
            "/auth/verify-email",
            json={"email": email, "token": issued_token, "tenant_id": tenant_id},
        )
        assert expired.status_code == 400
        assert expired.get_json()["error"] == "verification_token_expired"
    finally:
        _clean_user_email(email, tenant_id)


def test_verified_account_can_sign_in_when_session_creation_temporarily_fails(client, monkeypatch):
    email = f"verification-session-recovery-{uuid.uuid4().hex}@example.com"
    registration = post_public_registration(
        client,
        app,
        {"username": email.split("@", 1)[0], "email": email, "password": "StrongPass123!", "tenant_id": "verification-session-recovery"},
    )
    assert registration.status_code == 201, registration.get_data(as_text=True)
    tenant_id = registration.get_json()["user"]["tenant_id"]
    issued_token = registration.get_json()["verification_token"]
    original_create_session = advanced_features._create_session_record
    create_session_calls = 0

    def fail_once_then_create_session(*args, **kwargs):
        nonlocal create_session_calls
        create_session_calls += 1
        if create_session_calls == 1:
            raise AuthenticationUnavailable("session store unavailable")
        return original_create_session(*args, **kwargs)

    monkeypatch.setattr(advanced_features, "_create_session_record", fail_once_then_create_session)

    try:
        verification = client.post(
            "/auth/verify-email",
            json={"email": email, "token": issued_token, "tenant_id": tenant_id},
        )
        assert verification.status_code == 503
        assert verification.get_json()["error"]["code"] == "email_verified_sign_in_required"

        login = _login_and_verify_email_otp(
            client,
            {"username": email, "password": "StrongPass123!", "tenant_id": tenant_id},
        )
        assert login.status_code == 200, login.get_data(as_text=True)
        assert login.get_json()["access_token"]
    finally:
        _clean_user_email(email, tenant_id)


def test_login_requires_email_verification_only_after_valid_credentials(client, monkeypatch):
    _set_environment(monkeypatch, "test")
    import rate_limiter

    class TestDistributedLimiter:
        def __init__(self):
            self._limiter = rate_limiter.TokenBucketRateLimiter()

        def is_allowed(self, client_id, endpoint, max_per_minute, tokens_required=1):
            self._limiter.set_limits(max_per_minute)
            return self._limiter.is_allowed(client_id, endpoint, tokens_required)

    test_limiter = TestDistributedLimiter()
    monkeypatch.setattr(rate_limiter, "ENABLE_REDIS_RATE_LIMITING", True)
    monkeypatch.setattr(rate_limiter, "get_redis_limiter", lambda: test_limiter)
    email = f"unverified-{uuid.uuid4().hex}@example.com"
    tenant_id = f"verification-{uuid.uuid4().hex[:8]}"
    _clean_user_email(email, tenant_id)
    try:
        registration = post_public_registration(
            client,
            app,
            {"username": email, "email": email, "password": "StrongPass123!", "tenant_id": tenant_id},
        )
        assert registration.status_code == 201, registration.get_data(as_text=True)
        tenant_id = registration.get_json()["user"]["tenant_id"]
        verification_token = registration.get_json()["verification_token"]

        login = client.post(
            "/auth/login",
            json={"username": email, "password": "StrongPass123!", "tenant_id": tenant_id},
        )
        assert login.status_code == 403
        assert login.get_json()["error"] == "email_verification_required"
        assert "access_token" not in login.get_json()
        assert "refresh_token" not in login.get_json()

        verification = client.post(
            "/auth/verify-email",
            json={"email": email, "token": verification_token, "tenant_id": tenant_id},
        )
        assert verification.status_code == 200, verification.get_data(as_text=True)

        verified_login = _login_and_verify_email_otp(
            client,
            {"username": email, "password": "StrongPass123!", "tenant_id": tenant_id},
        )
        assert verified_login.status_code == 200, verified_login.get_data(as_text=True)
        assert verified_login.get_json()["access_token"]

        invalid_login = client.post(
            "/auth/login",
            json={"username": email, "password": "WrongPass123!", "tenant_id": tenant_id},
        )
        assert invalid_login.status_code == 401, invalid_login.get_data(as_text=True)
        assert invalid_login.get_json()["error"] == "invalid_credentials"
    finally:
        _clean_user_email(email, tenant_id)


def test_onboarding_requires_core_profile_data_but_not_every_operational_detail():
    profile = dict(advanced_features._ONBOARDING_DEFAULTS)
    profile.update({
        "organization_name": "Community Cooperative",
        "organization_type": "SACCO",
        "industry": "SACCOs and Credit Cooperatives",
        "country": "KE",
        "contact_phone": "+254700000000",
        "region": "Nairobi",
        "city": "Nairobi",
        "business_email": "finance@community.example",
        "organization_logo": "data:image/png;base64,iVBORw0KGgo=",
    })

    assert not advanced_features._onboarding_organization_is_complete(profile)
    profile.update({
        "registration_number": "BN-RPC2G7RR",
        "tax_identifier": "P000594487J",
    })
    assert advanced_features._onboarding_organization_is_complete(profile)
    assert not advanced_features._onboarding_organization_is_complete({
        **profile,
        "registration_number": "",
    })
    assert not advanced_features._onboarding_organization_is_complete({
        **profile,
        "registration_number": "   ",
    })
    assert not advanced_features._onboarding_organization_is_complete({**profile, "tax_identifier": ""})
    assert not advanced_features._onboarding_organization_is_complete({
        **profile,
        "tax_identifier": "   ",
    })
    assert not advanced_features._onboarding_organization_is_complete({
        **profile,
        "organization_logo": "",
    })

    profile["registration_status"] = "Yes"
    assert advanced_features._onboarding_organization_is_complete(profile)
    profile.update({
        "legal_registered_name": "Community Cooperative Limited",
        "registration_number": "C12345",
        "registration_country": "KE",
        "registration_authority": "Business Registration Service",
    })
    assert advanced_features._onboarding_organization_is_complete(profile)


def test_mpesa_configuration_draft_is_partially_validated_before_encrypted_persistence(
    client, monkeypatch, distributed_auth_rate_limiter,
):
    _set_environment(monkeypatch, "test")
    email = f"mpesa-draft-{uuid.uuid4().hex}@example.com"
    tenant_id = f"mpesa-draft-{uuid.uuid4().hex[:8]}"
    _clean_user_email(email, tenant_id)
    registration = post_public_registration(
        client,
        app,
        {
            "username": email,
            "email": email,
            "password": "StrongPass123!",
            "tenant_id": tenant_id,
            "display_name": "M-Pesa Draft",
            "terms_accepted": True,
        },
    )
    assert registration.status_code == 201, registration.get_data(as_text=True)
    token_data = registration.get_json()
    tenant_id = token_data["user"]["tenant_id"]
    verification = client.post(
        "/auth/verify-email",
        json={
            "email": email,
            "token": token_data["verification_token"],
            "tenant_id": tenant_id,
        },
    )
    assert verification.status_code == 200, verification.get_data(as_text=True)
    headers = {"Authorization": f"Bearer {verification.get_json()['access_token']}"}
    draft = {
        "shortcode": "1234",
        "shortcode_type": "paybill",
        "business_identifier_name": "Draft business",
        "register_callbacks": False,
    }
    invalid_draft = client.post(
        "/auth/onboarding/progress",
        headers=headers,
        json={
            "current_step": "organization",
            "data": {
                "mpesa_configuration_draft": {
                    **draft,
                    "shortcode": "12345678",
                },
            },
        },
    )
    assert invalid_draft.status_code == 400
    assert invalid_draft.get_json()["error"]["code"] == "invalid_request"

    saved = client.post(
        "/auth/onboarding/progress",
        headers=headers,
        json={
            "current_step": "organization",
            "data": {"mpesa_configuration_draft": draft},
        },
    )
    assert saved.status_code == 200, saved.get_data(as_text=True)
    assert saved.get_json()["data"]["mpesa_configuration_draft"] == draft
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(
            id=token_data["user"]["id"],
            tenant_id=tenant_id,
        ).one()
        stored_draft = account.attributes["onboarding"]["data"]["mpesa_configuration_draft"]
        assert isinstance(stored_draft, str)
        assert stored_draft.startswith("enc:v2:")
        assert "Draft business" not in stored_draft
        assert "1234" not in stored_draft

    restored = client.get("/auth/onboarding", headers=headers)
    assert restored.status_code == 200, restored.get_data(as_text=True)
    assert restored.get_json()["data"]["mpesa_configuration_draft"] == draft

@pytest.mark.parametrize(
    ("monthly_volume", "daily_average_min", "daily_average_max"),
    [
        ("25000", "833.3", "833.3"),
        ("50,001+", "1666.7", None),
        ("", None, None),
    ],
)
def test_onboarding_volume_recommendation_uses_thirty_day_average_without_capacity_claims(
    monthly_volume,
    daily_average_min,
    daily_average_max,
):
    recommendation = advanced_features._onboarding_volume_recommendation(monthly_volume)

    assert recommendation["monthly_volume"] == monthly_volume
    assert recommendation["daily_average_min"] == daily_average_min
    assert recommendation["daily_average_max"] == daily_average_max
    assert recommendation["basis_days"] == 30
    assert recommendation["capacity_status"] == "not_benchmarked"


def test_operational_services_require_sources_but_interest_only_services_do_not():
    assert service_registry.missing_required_source_ids(
        ["mpesa_transaction_reconciliation"],
        ["mpesa"],
    ) == ["csv"]
    assert service_registry.missing_required_source_ids(
        ["pos_sales_reconciliation"],
        [],
    ) == []
    assert service_registry.missing_required_source_ids(
        ["transaction_monitoring", "fraud_anomaly_detection"],
        ["mpesa"],
    ) == []


def test_onboarding_logo_is_a_bounded_image_data_url():
    assert advanced_features._validate_onboarding_logo("")
    assert advanced_features._validate_onboarding_logo("data:image/png;base64,iVBORw0KGgo=")
    safe_svg = base64.b64encode(b'<svg xmlns="http://www.w3.org/2000/svg"><circle r="10"/></svg>').decode("ascii")
    assert advanced_features._validate_onboarding_logo(f"data:image/svg+xml;base64,{safe_svg}")
    assert not advanced_features._validate_onboarding_logo("data:text/html;base64,PGh0bWw+")
    assert not advanced_features._validate_onboarding_logo("data:image/png;base64,PGh0bWw+")
    assert not advanced_features._validate_onboarding_logo("data:image/png;base64,not-valid-base64")
    unsafe_svg = base64.b64encode(b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>').decode("ascii")
    assert not advanced_features._validate_onboarding_logo(f"data:image/svg+xml;base64,{unsafe_svg}")
    remote_svg = base64.b64encode(
        b'<svg xmlns="http://www.w3.org/2000/svg"><image href="https://example.invalid/logo.png"/></svg>'
    ).decode("ascii")
    assert not advanced_features._validate_onboarding_logo(f"data:image/svg+xml;base64,{remote_svg}")

    oversized_png = b"\x89PNG\r\n\x1a\n" + b"x" * (384 * 1024)
    encoded_logo = base64.b64encode(oversized_png).decode("ascii")
    assert not advanced_features._validate_onboarding_logo(f"data:image/png;base64,{encoded_logo}")


def test_kra_onboarding_attestation_is_pin_and_name_bound_and_persists(monkeypatch):
    monkeypatch.setenv("JWT_SECRET_KEY", "test-attestation-key")
    pin = "P318295670X"
    legal_name = "Acme Finance Limited"
    state = {
        "kra_pin_validation": {
            "fingerprint": advanced_features._kra_pin_fingerprint(pin, legal_name),
            "verified_at": datetime.now(timezone.utc).isoformat(),
            "pin_active": True,
            "name_matches": True,
        },
    }

    assert advanced_features._onboarding_kra_pin_is_verified(state, pin, legal_name)
    assert not advanced_features._onboarding_kra_pin_is_verified(
        state,
        pin,
        "Different Legal Name",
    )
    assert not advanced_features._onboarding_kra_pin_is_verified(
        state,
        "P318295671X",
        legal_name,
    )

    state["kra_pin_validation"]["verified_at"] = (
        datetime.now(timezone.utc) - timedelta(hours=2)
    ).isoformat()
    assert advanced_features._onboarding_kra_pin_is_verified(state, pin, legal_name)


def test_onboarding_source_and_reconciliation_draft_are_validated_and_persisted(
    client, monkeypatch, distributed_auth_rate_limiter,
):
    _set_environment(monkeypatch, "test")
    email = f"financial-onboarding-{uuid.uuid4().hex}@example.com"
    tenant_id = f"financial-onboarding-{uuid.uuid4().hex[:8]}"
    _clean_user_email(email, tenant_id)
    registration = post_public_registration(
        client,
        app,
        {
            "username": email,
            "email": email,
            "password": "StrongPass123!",
            "tenant_id": tenant_id,
            "display_name": "Financial Onboarding",
            "terms_accepted": True,
        },
    )
    assert registration.status_code == 201, registration.get_data(as_text=True)
    token_data = registration.get_json()
    tenant_id = token_data["user"]["tenant_id"]
    verification = client.post(
        "/auth/verify-email",
        json={
            "email": email,
            "token": token_data["verification_token"],
            "tenant_id": tenant_id,
        },
    )
    assert verification.status_code == 200, verification.get_data(as_text=True)
    headers = {"Authorization": f"Bearer {verification.get_json()['access_token']}"}
    foreign_provider_id = f"provider_{uuid.uuid4().hex[:12]}"
    with SessionLocal() as session:
        session.add(PaymentProvider(
            id=foreign_provider_id,
            tenant_id=f"other-{tenant_id}",
            name="Other tenant verified source",
            provider_type="mpesa",
            status="active",
            connection_status="connected",
            health_status="healthy",
            health_details={"callback_status": "received"},
        ))
        session.commit()
    try:
        blocked_progress = client.post(
            "/auth/onboarding/progress",
            headers=headers,
            json={
                "current_step": "reconciliation",
                "data": {"reconciliation_method": "Spreadsheets"},
            },
        )
        assert blocked_progress.status_code == 409
        assert blocked_progress.get_json()["error"]["code"] == "financial_source_configuration_required"
    finally:
        with SessionLocal() as session:
            session.query(PaymentProvider).filter_by(
                id=foreign_provider_id,
                tenant_id=f"other-{tenant_id}",
            ).delete(synchronize_session=False)
            session.commit()
    saved_unverified_provider_id = f"provider_{uuid.uuid4().hex[:12]}"
    with SessionLocal() as session:
        session.add(PaymentProvider(
            id=saved_unverified_provider_id,
            tenant_id=tenant_id,
            name="Saved M-Pesa configuration",
            provider_type="mpesa",
            status="inactive",
            connection_status="error",
            health_status="degraded",
        ))
        session.commit()
    try:
        with SessionLocal() as session:
            assert advanced_features._onboarding_has_saved_financial_source(
                session,
                tenant_id,
            )
            assert not advanced_features._onboarding_has_verified_financial_source(
                session,
                tenant_id,
            )
        saved_configuration_progress = client.post(
            "/auth/onboarding/progress",
            headers=headers,
            json={
                "current_step": "reconciliation",
                "data": {"reconciliation_method": "Spreadsheets"},
            },
        )
        assert saved_configuration_progress.status_code == 422
        assert saved_configuration_progress.get_json()["error"]["code"] == "onboarding_incomplete"
    finally:
        with SessionLocal() as session:
            session.query(PaymentProvider).filter_by(
                id=saved_unverified_provider_id,
                tenant_id=tenant_id,
            ).delete(synchronize_session=False)
            session.commit()
    registered_provider_id = f"provider_{uuid.uuid4().hex[:12]}"
    with SessionLocal() as session:
        session.add(PaymentProvider(
            id=registered_provider_id,
            tenant_id=tenant_id,
            name="Daraja registration accepted",
            provider_type="mpesa",
            status="active",
            connection_status="connected",
            health_status="degraded",
            health_details={"callback_status": "registered"},
        ))
        session.commit()
    try:
        with SessionLocal() as session:
            assert advanced_features._onboarding_has_verified_financial_source(
                session,
                tenant_id,
            )
    finally:
        with SessionLocal() as session:
            session.query(PaymentProvider).filter_by(
                id=registered_provider_id,
                tenant_id=tenant_id,
            ).delete(synchronize_session=False)
            session.commit()
    payload = {
        "current_step": "organization",
        "data": {
            "organization_name": "Acme Finance",
            "organization_logo": "data:image/png;base64,iVBORw0KGgo=",
            "organization_type": "Merchant",
            "industry": "Financial services",
            "registration_number": "C123456",
            "tax_identifier": "P000594487J",
            "registration_country": "Kenya",
            "country": "Kenya",
            "contact_phone": "+254700000000",
            "region": "Nairobi",
            "city": "Nairobi",
            "selected_source_ids": ["mpesa"],
            "selected_service_ids": ["mpesa_transaction_reconciliation", "data_quality_checks"],
            "financial_source_configurations": {
                "mpesa": {"display_name": "Main Till", "account_type": "Till", "currency": "KES"},
            },
            "reconciliation_draft": {
                "name": "Daily payment reconciliation",
                "method": "payment_to_ledger",
                "primary_source_id": "mpesa",
                "primary_source_role": "payment_source",
                "comparison_source_id": "csv",
                "comparison_source_role": "ledger",
                "reference_field": "provider_reference",
                "amount_tolerance": "0.00",
                "time_window_minutes": 15,
                "time_zone": "Africa/Nairobi",
                "processing_mode": "manual",
                "exception_severity": "medium",
                "require_manual_review": True,
                "matching_passes": [
                    {
                        "id": "exact",
                        "enabled": True,
                        "order": 1,
                        "primary_field": "provider_reference",
                        "comparison_field": "reference",
                    },
                    {
                        "id": "composite",
                        "enabled": True,
                        "order": 2,
                        "signals": ["amount", "phone"],
                        "time_window_minutes": 15,
                    },
                    {
                        "id": "fuzzy",
                        "enabled": True,
                        "order": 3,
                        "primary_field": "customer_name",
                        "comparison_field": "debtor_name",
                        "threshold": 0.85,
                    },
                ],
                "exception_routing": "manual_review",
                "fraud_guardrails": {
                    "anomaly_detection_enabled": False,
                    "velocity_enabled": False,
                    "velocity_limit_per_minute": 20,
                    "isolation_forest_enabled": False,
                },
                "workflows": [{
                    "method": "payment_to_ledger",
                    "primary_source_id": "mpesa",
                    "comparison_source_id": "csv",
                }],
                "source_streams": {
                    "mpesa": ["payments", "refunds"],
                    "csv": ["payments"],
                },
            },
        },
    }

    saved = client.post("/auth/onboarding/progress", headers=headers, json=payload)
    assert saved.status_code == 200, saved.get_data(as_text=True)
    assert saved.get_json()["data"]["selected_source_ids"] == ["mpesa"]
    assert saved.get_json()["data"]["selected_service_ids"] == [
        "mpesa_transaction_reconciliation",
        "data_quality_checks",
    ]
    assert saved.get_json()["data"]["financial_source_configurations"] == payload["data"]["financial_source_configurations"]
    assert saved.get_json()["data"]["reconciliation_draft"] == payload["data"]["reconciliation_draft"]

    unsupported_rules = (
        {"reference_field": "invoice_reference"},
        {"exception_severity": "low"},
        {"require_manual_review": False},
        {"source_streams": {"mpesa": ["payments", "unlisted"], "csv": ["payments"]}},
    )
    for unsupported_rule in unsupported_rules:
        invalid_rule = {
            **payload,
            "data": {
                **payload["data"],
                "reconciliation_draft": {
                    **payload["data"]["reconciliation_draft"],
                    **unsupported_rule,
                },
            },
        }
        rejected_rule = client.post(
            "/auth/onboarding/progress",
            headers=headers,
            json=invalid_rule,
        )
        assert rejected_rule.status_code == 400, rejected_rule.get_data(as_text=True)

    invalid = client.post(
        "/auth/onboarding/progress",
        headers=headers,
        json={"current_step": "sources", "data": {"selected_source_ids": ["mpesa", "../tenant-b"]}},
    )
    assert invalid.status_code == 400
    unsupported_source = client.post(
        "/auth/onboarding/progress",
        headers=headers,
        json={"current_step": "sources", "data": {"selected_source_ids": ["unlisted-provider"]}},
    )
    assert unsupported_source.status_code == 400
    unsupported_service = client.post(
        "/auth/onboarding/progress",
        headers=headers,
        json={"current_step": "sources", "data": {"selected_service_ids": ["unlisted-service"]}},
    )
    assert unsupported_service.status_code == 400

    invalid_secret = client.post(
        "/auth/onboarding/progress",
        headers=headers,
        json={
            "current_step": "sources",
            "data": {
                "selected_source_ids": ["mpesa"],
                "financial_source_configurations": {
                    "mpesa": {"display_name": "Main Till", "account_type": "Till", "currency": "KES", "api_key": "not-allowed"},
                },
            },
        },
    )
    assert invalid_secret.status_code == 400

    invalid_currency_type = client.post(
        "/auth/onboarding/progress",
        headers=headers,
        json={
            "current_step": "sources",
            "data": {
                "financial_source_configurations": {
                    "mpesa": {"display_name": "Main Till", "account_type": "Till", "currency": []},
                },
            },
        },
    )
    assert invalid_currency_type.status_code == 400
    invalid_method_type = client.post(
        "/auth/onboarding/progress",
        headers=headers,
        json={
            "current_step": "sources",
            "data": {
                "selected_source_ids": ["mpesa", "csv"],
                "reconciliation_draft": {
                    **payload["data"]["reconciliation_draft"],
                    "method": [],
                },
            },
        },
    )
    assert invalid_method_type.status_code == 400
    invalid_amount_tolerance = client.post(
        "/auth/onboarding/progress",
        headers=headers,
        json={
            "current_step": "sources",
            "data": {
                "selected_source_ids": ["mpesa", "csv"],
                "reconciliation_draft": {
                    **payload["data"]["reconciliation_draft"],
                    "amount_tolerance": "12345678901234567.00",
                },
            },
        },
    )
    assert invalid_amount_tolerance.status_code == 400

    resumed = client.get("/auth/onboarding", headers=headers)
    assert resumed.status_code == 200, resumed.get_data(as_text=True)
    assert resumed.get_json()["data"]["selected_source_ids"] == ["mpesa"]
    assert resumed.get_json()["data"]["selected_service_ids"] == [
        "mpesa_transaction_reconciliation",
        "data_quality_checks",
    ]
    assert resumed.get_json()["data"]["reconciliation_draft"] == payload["data"]["reconciliation_draft"]


def test_new_account_onboarding_progress_is_saved_and_completion_is_idempotent(
    client,
    monkeypatch,
    distributed_auth_rate_limiter,
):
    _set_environment(monkeypatch, "test")

    class MemoryR2:
        def __init__(self):
            self.objects = {}

        def put_object(self, key, body, content_type, sha256, content_length):
            content = body.read(content_length + 1)
            assert len(content) == content_length
            self.objects[key] = content

        def get_object(self, key):
            return BytesIO(self.objects[key])

        def delete_object(self, key):
            self.objects.pop(key, None)

    r2_store = MemoryR2()
    monkeypatch.setattr(advanced_features, "_onboarding_r2_storage", lambda: r2_store)
    email = f"onboarding-{uuid.uuid4().hex}@example.com"
    tenant_id = f"onboarding-{uuid.uuid4().hex[:8]}"
    _clean_user_email(email, tenant_id)
    try:
        registration = post_public_registration(
            client,
            app,
            {
                "username": email,
                "email": email,
                "password": "StrongPass123!",
                "tenant_id": tenant_id,
                "display_name": "Onboarding Person",
                "terms_accepted": True,
            },
        )
        assert registration.status_code == 201, registration.get_data(as_text=True)
        tenant_id = registration.get_json()["user"]["tenant_id"]
        with SessionLocal() as session:
            account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
            assert account.attributes["onboarding"]["required"] is True
            assert account.attributes["onboarding"]["current_step"] == "organization"
            assert account.attributes["onboarding"]["data"]["terms_accepted"] is True

        verification = client.post(
            "/auth/verify-email",
            json={
                "email": email,
                "token": registration.get_json()["verification_token"],
                "tenant_id": tenant_id,
            },
        )
        assert verification.status_code == 200, verification.get_data(as_text=True)
        headers = {"Authorization": f"Bearer {verification.get_json()['access_token']}"}

        with SessionLocal() as session:
            session.add(PaymentProvider(
                id=f"provider_{uuid.uuid4().hex[:12]}",
                tenant_id=tenant_id,
                name="Verified test Daraja",
                provider_type="mpesa",
                status="active",
                connection_status="connected",
                health_status="healthy",
                health_details={"callback_status": "received"},
            ))
            session.commit()

        status = client.get("/auth/onboarding", headers=headers)
        assert status.status_code == 200, status.get_data(as_text=True)
        status_body = status.get_json()
        assert status_body["onboarding_required"] is True
        assert status_body["current_step"] == "organization"
        assert status_body["data"]["terms_accepted"] is True
        assert "Africa/Nairobi" in status_body["supported_time_zones"]
        assert set(status_body["supported_currencies"]) == {"KES", "USD", "UGX", "TZS", "RWF", "EUR", "GBP"}
        assert status_body["user"] == {
            "display_name": "Onboarding Person",
            "email": email,
            "email_verified": True,
        }
        assert status_body["data"]["verification_people"] == []
        unauthorized_review_queue = client.get(
            "/auth/review/organization-verification",
            headers=headers,
        )
        assert unauthorized_review_queue.status_code == 403
        unauthorized_onboarding_review_queue = client.get(
            "/auth/review/onboarding-verification",
            headers=headers,
        )
        assert unauthorized_onboarding_review_queue.status_code == 403

        for invalid_step in ([], {}):
            invalid_progress = client.post(
                "/auth/onboarding/progress",
                headers=headers,
                json={"current_step": invalid_step, "data": {"organization_name": "Acme Finance"}},
            )
            assert invalid_progress.status_code == 400
            assert invalid_progress.get_json()["error"]["code"] == "invalid_request"

        incomplete_completion = client.post("/auth/onboarding/complete", headers=headers, json={})
        assert incomplete_completion.status_code == 422
        assert incomplete_completion.get_json()["error"]["code"] == "onboarding_incomplete"

        saved_organization = client.post(
            "/auth/onboarding/progress",
            headers=headers,
            json={
                "current_step": "organization",
                "data": {
                    "organization_name": "Acme Finance",
                    "organization_type": "Merchant",
                    "industry": "Financial services",
                    "country": "Kenya",
                    "business_email": email,
                    "contact_phone": "+254700000000",
                    "legal_registered_name": "Acme Finance Limited",
                    "registration_status": "Yes",
                    "registration_number": "C123456",
                    "organization_logo": "data:image/png;base64,iVBORw0KGgo=",
                    "verification_people": [{
                        "name": "Amina Njeri",
                        "role": "director_ubo",
                        "id_type": "national_id",
                        "id_number": "12345678",
                        "email": "amina@example.com",
                        "phone": "+254712345678",
                    }],
                    "ownership_records": [{
                        "id": "owner-1",
                        "owner_type": "individual",
                        "name": "Amina Njeri",
                        "relationship": "Shareholder",
                        "percentage": "60",
                        "voting_rights": "60",
                        "control_basis": "Equity",
                        "directness": "direct",
                        "parent_entity": "",
                        "country": "KE",
                        "evidence": "Share register",
                    }],
                    "authorized_representatives": [{
                        "id": "representative-1",
                        "name": "Amina Njeri",
                        "role": "Finance lead",
                        "email": "amina@example.com",
                        "phone": "+254712345678",
                        "permissions": ["View reports"],
                        "authority_basis": "Board resolution",
                    }],
                    "license_sector": "not_applicable",
                    "tax_identifier": "P000594487J",
                    "registration_country": "Kenya",
                    "registration_authority": "Business Registration Service",
                    "employee_count": "25",
                    "branch_count": "3",
                    "business_size": "Small",
                    "finance_user_count": "4",
                    "primary_contact_name": "Onboarding Person",
                    "primary_contact_title": "Finance Manager",
                    "primary_contact_email": email,
                    "primary_contact_phone": "+254700000001",
                    "region": "Nairobi",
                    "city": "Nairobi",
                    "physical_address": "Finance House",
                    "postal_address": "P.O. Box 100",
                    "postal_code": "00100",
                    "preferred_display_name": "Acme",
                },
            },
        )
        assert saved_organization.status_code == 200, saved_organization.get_data(as_text=True)
        assert saved_organization.get_json()["current_step"] == "organization"
        assert saved_organization.get_json()["data"]["organization_logo"] == "data:image/png;base64,iVBORw0KGgo="
        assert saved_organization.get_json()["data"]["verification_people"][0]["id_number"] == "12345678"
        assert saved_organization.get_json()["data"]["ownership_records"][0]["name"] == "Amina Njeri"
        assert saved_organization.get_json()["data"]["authorized_representatives"][0]["authority_basis"] == "Board resolution"
        with SessionLocal() as session:
            saved_account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
            encrypted_people = saved_account.attributes["onboarding"]["data"]["verification_people"]
            encrypted_owners = saved_account.attributes["onboarding"]["data"]["ownership_records"]
            encrypted_representatives = saved_account.attributes["onboarding"]["data"]["authorized_representatives"]
            assert encrypted_people.startswith("enc:v2:")
            assert "12345678" not in encrypted_people
            assert advanced_features.decrypt_value(encrypted_people)[0]["id_number"] == "12345678"
            assert encrypted_owners.startswith("enc:v2:")
            assert "Amina Njeri" not in encrypted_owners
            assert advanced_features.decrypt_value(encrypted_owners)[0]["name"] == "Amina Njeri"
            assert encrypted_representatives.startswith("enc:v2:")
            assert "Amina Njeri" not in encrypted_representatives
            assert advanced_features.decrypt_value(encrypted_representatives)[0]["email"] == "amina@example.com"
        reloaded_onboarding = client.get("/auth/onboarding", headers=headers)
        assert reloaded_onboarding.status_code == 200
        assert reloaded_onboarding.get_json()["data"]["ownership_records"][0]["name"] == "Amina Njeri"
        assert reloaded_onboarding.get_json()["data"]["authorized_representatives"][0]["email"] == "amina@example.com"

        class VerifiedKraService:
            def normalize_pin(self, pin):
                return pin.strip().upper()

            def submit(self, pin, declared_legal_name, **_kwargs):
                assert pin == "P000594487J"
                assert declared_legal_name == "Acme Finance Limited"
                return {
                    "status": "verified",
                    "provider_status": "verified",
                    "reason": "active_pin",
                    "pin_active": True,
                    "name_matches": True,
                }

        monkeypatch.setattr(advanced_features, "KraVerificationService", VerifiedKraService)
        kra_verification = client.post(
            "/auth/onboarding/kra-pin/verify",
            headers=headers,
            json={"tax_identifier": "P000594487J"},
        )
        assert kra_verification.status_code == 200, kra_verification.get_data(as_text=True)
        assert kra_verification.get_json()["status"] == "verified"
        onboarding_status = client.get("/auth/onboarding", headers=headers).get_json()
        assert onboarding_status["kra_pin_verified"] is True
        assert onboarding_status["kra_pin_name_match_status"] == "matched"

        changed_pin = client.post(
            "/auth/onboarding/progress",
            headers=headers,
            json={
                "current_step": "organization",
                "data": {"tax_identifier": "P000594488J"},
            },
        )
        assert changed_pin.status_code == 200, changed_pin.get_data(as_text=True)
        assert client.get("/auth/onboarding", headers=headers).get_json()["kra_pin_verified"] is False
        restored_pin = client.post(
            "/auth/onboarding/progress",
            headers=headers,
            json={
                "current_step": "organization",
                "data": {"tax_identifier": "P000594487J"},
            },
        )
        assert restored_pin.status_code == 200, restored_pin.get_data(as_text=True)
        kra_verification = client.post(
            "/auth/onboarding/kra-pin/verify",
            headers=headers,
            json={"tax_identifier": "P000594487J"},
        )
        assert kra_verification.status_code == 200

        changed_legal_name = client.post(
            "/auth/onboarding/progress",
            headers=headers,
            json={
                "current_step": "organization",
                "data": {"legal_registered_name": "Different Finance Limited"},
            },
        )
        assert changed_legal_name.status_code == 200
        assert client.get("/auth/onboarding", headers=headers).get_json()["kra_pin_verified"] is False
        restored_legal_name = client.post(
            "/auth/onboarding/progress",
            headers=headers,
            json={
                "current_step": "organization",
                "data": {"legal_registered_name": "Acme Finance Limited"},
            },
        )
        assert restored_legal_name.status_code == 200
        assert client.get("/auth/onboarding", headers=headers).get_json()["kra_pin_verified"] is False
        kra_verification = client.post(
            "/auth/onboarding/kra-pin/verify",
            headers=headers,
            json={"tax_identifier": "P000594487J"},
        )
        assert kra_verification.status_code == 200

        invalid_industry = client.post(
            "/auth/onboarding/progress",
            headers=headers,
            json={
                "current_step": "organization",
                "data": {"industry": "Not a supported industry"},
            },
        )
        assert invalid_industry.status_code == 400
        assert invalid_industry.get_json()["error"]["code"] == "invalid_request"

        supported_industry = client.post(
            "/auth/onboarding/progress",
            headers=headers,
            json={
                "current_step": "organization",
                "data": {"industry": "SACCOs and Credit Cooperatives"},
            },
        )
        assert supported_industry.status_code == 200, supported_industry.get_data(as_text=True)
        current_industry = client.post(
            "/auth/onboarding/progress",
            headers=headers,
            json={"current_step": "organization", "data": {"industry": "Banking"}},
        )
        assert current_industry.status_code == 200, current_industry.get_data(as_text=True)
        assert current_industry.get_json()["data"]["industry"] == "Banking"
        assert saved_organization.get_json()["data"]["registration_number"] == "C123456"
        assert saved_organization.get_json()["data"]["business_size"] == "Small"
        assert saved_organization.get_json()["data"]["primary_contact_email"] == email

        empty_optional_registration = client.post(
            "/auth/onboarding/progress",
            headers=headers,
            json={"current_step": "organization", "data": {"registration_status": ""}},
        )
        assert empty_optional_registration.status_code == 200, empty_optional_registration.get_data(as_text=True)
        restored_registration_status = client.post(
            "/auth/onboarding/progress",
            headers=headers,
            json={"current_step": "organization", "data": {"registration_status": "Yes"}},
        )
        assert restored_registration_status.status_code == 200, restored_registration_status.get_data(as_text=True)

        invalid_registration_date = client.post(
            "/auth/onboarding/progress",
            headers=headers,
            json={"current_step": "organization", "data": {"incorporation_date": "2024-02-30"}},
        )
        assert invalid_registration_date.status_code == 400
        assert invalid_registration_date.get_json()["error"]["code"] == "invalid_request"
        invalid_branch_count = client.post(
            "/auth/onboarding/progress",
            headers=headers,
            json={"current_step": "organization", "data": {"branch_count": "0"}},
        )
        assert invalid_branch_count.status_code == 400
        assert invalid_branch_count.get_json()["error"]["code"] == "invalid_request"
        monthly_volume_range = client.post(
            "/auth/onboarding/progress",
            headers=headers,
            json={"current_step": "organization", "data": {"monthly_volume": "0-1,000"}},
        )
        assert monthly_volume_range.status_code == 200, monthly_volume_range.get_data(as_text=True)
        assert monthly_volume_range.get_json()["data"]["monthly_volume"] == "0-1,000"
        resumed_volume = client.get("/auth/onboarding", headers=headers)
        assert resumed_volume.status_code == 200, resumed_volume.get_data(as_text=True)
        assert resumed_volume.get_json()["data"]["volume_recommendation"] == (
            monthly_volume_range.get_json()["data"]["volume_recommendation"]
        )
        assert monthly_volume_range.get_json()["data"]["volume_recommendation"] == {
            "monthly_volume": "0-1,000",
            "daily_average_min": "0.0",
            "daily_average_max": "33.3",
            "basis_days": 30,
            "capacity_status": "not_benchmarked",
            "recommendation": (
                "Planning estimate only. PesaGuard has no validated capacity benchmark for this volume; "
                "run a representative controlled test before activation."
            ),
        }

        duplicate_organization_id = f"org_{uuid.uuid4().hex[:12]}"
        with SessionLocal() as session:
            session.add(Organization(
                id=duplicate_organization_id,
                tenant_id=tenant_id,
                name="Existing Acme",
                slug=f"existing-{uuid.uuid4().hex[:8]}",
                owner_user_id=saved_organization.get_json()["user"]["id"] if saved_organization.get_json().get("user") else "existing-owner",
                settings={"registration_number": "c123456"},
            ))
            session.commit()
        duplicate_without_registration_status = client.post(
            "/auth/onboarding/progress",
            headers=headers,
            json={
                "current_step": "workspace",
                "data": {
                    "registration_status": "",
                    "registration_number": "C123456",
                },
            },
        )
        assert duplicate_without_registration_status.status_code == 409
        assert duplicate_without_registration_status.get_json()["error"]["code"] == "duplicate_organization"
        duplicate_registration = client.post(
            "/auth/onboarding/progress",
            headers=headers,
            json={"current_step": "workspace", "data": {"registration_number": "C123456"}},
        )
        assert duplicate_registration.status_code == 409
        assert duplicate_registration.get_json()["error"]["code"] == "duplicate_organization"
        with SessionLocal() as session:
            session.query(Organization).filter_by(id=duplicate_organization_id).delete()
            session.commit()

        other_tenant_id = f"other-{uuid.uuid4().hex[:8]}"
        other_tenant_organization_id = f"org_{uuid.uuid4().hex[:12]}"
        with SessionLocal() as session:
            session.add(Organization(
                id=other_tenant_organization_id,
                tenant_id=other_tenant_id,
                name="Acme in another tenant",
                slug=f"other-{uuid.uuid4().hex[:8]}",
                owner_user_id="other-tenant-owner",
                settings={"registration_number": "C123456"},
            ))
            session.commit()
        try:
            other_tenant_registration = client.post(
                "/auth/onboarding/progress",
                headers=headers,
                json={
                    "current_step": "verification",
                    "data": {
                        "registration_number": "C123456",
                        "workspace_name": "Acme Finance",
                        "workspace_slug": "acme-finance-onboarding",
                        "default_currency": "KES",
                        "time_zone": "Africa/Nairobi",
                    },
                },
            )
        finally:
            with SessionLocal() as session:
                session.query(Organization).filter_by(id=other_tenant_organization_id).delete()
                session.commit()
        assert other_tenant_registration.status_code == 200, other_tenant_registration.get_data(as_text=True)

        incomplete_other = client.post(
            "/auth/onboarding/progress",
            headers=headers,
            json={
                "current_step": "workspace",
                "data": {
                    "organization_type": "Other",
                    "industry": "Other",
                },
            },
        )
        assert incomplete_other.status_code == 422
        assert incomplete_other.get_json()["error"]["code"] == "onboarding_incomplete"

        saved_other_organization = client.post(
            "/auth/onboarding/progress",
            headers=headers,
            json={
                "current_step": "organization",
                "data": {
                    "organization_type": "Other",
                    "organization_type_other": "Community savings cooperative",
                    "industry": "Other",
                    "industry_other": "Community-based financial services",
                },
            },
        )
        assert saved_other_organization.status_code == 200, saved_other_organization.get_data(as_text=True)
        assert saved_other_organization.get_json()["data"]["organization_type_other"] == "Community savings cooperative"
        assert saved_other_organization.get_json()["data"]["industry_other"] == "Community-based financial services"

        for currency in ("KES", "USD", "UGX", "TZS", "RWF", "EUR", "GBP"):
            supported_currency = client.post(
                "/auth/onboarding/progress",
                headers=headers,
                json={"current_step": "organization", "data": {"default_currency": currency}},
            )
            assert supported_currency.status_code == 200, supported_currency.get_data(as_text=True)
            assert supported_currency.get_json()["data"]["default_currency"] == currency

        invalid_currency = client.post(
            "/auth/onboarding/progress",
            headers=headers,
            json={"current_step": "organization", "data": {"default_currency": "XYZ"}},
        )
        assert invalid_currency.status_code == 400
        assert invalid_currency.get_json()["error"]["code"] == "invalid_request"

        invalid_time_zone = client.post(
            "/auth/onboarding/progress",
            headers=headers,
            json={"current_step": "organization", "data": {"time_zone": "Mars/Phobos"}},
        )
        assert invalid_time_zone.status_code == 400
        assert invalid_time_zone.get_json()["error"]["code"] == "invalid_request"

        saved_workspace = client.post(
            "/auth/onboarding/progress",
            headers=headers,
            json={
                "current_step": "workspace",
                "data": {
                    "workspace_name": "Acme Finance",
                    "workspace_slug": "acme-finance-onboarding",
                    "default_currency": "KES",
                    "time_zone": "Africa/Nairobi",
                },
            },
        )
        assert saved_workspace.status_code == 409, saved_workspace.get_data(as_text=True)
        assert saved_workspace.get_json()["error"]["code"] == "organization_verification_required"
        saved_workspace_details = client.post(
            "/auth/onboarding/progress",
            headers=headers,
            json={
                "current_step": "verification",
                "data": {
                    "workspace_name": "Acme Finance",
                    "workspace_slug": "acme-finance-onboarding",
                    "default_currency": "KES",
                    "time_zone": "Africa/Nairobi",
                },
            },
        )
        assert saved_workspace_details.status_code == 200, saved_workspace_details.get_data(as_text=True)
        distributed_auth_rate_limiter.reset(f"user_{saved_account.id}", "auth_onboarding_progress")

        missing_required_evidence = client.post(
            "/auth/onboarding/progress",
            headers=headers,
            json={"current_step": "ownership", "data": {"terms_accepted": True}},
        )
        assert missing_required_evidence.status_code == 422, missing_required_evidence.get_data(as_text=True)
        assert missing_required_evidence.get_json()["error"]["code"] == "onboarding_verification_incomplete"

        invalid_evidence = client.post(
            "/auth/onboarding/verification-documents",
            headers=headers,
            data={
                "document_type": "certificate_of_incorporation",
                "file": (BytesIO(b"<html>not a PDF</html>"), "certificate.pdf", "application/pdf"),
            },
            content_type="multipart/form-data",
        )
        assert invalid_evidence.status_code == 400
        assert invalid_evidence.get_json()["error"]["code"] == "invalid_evidence_file"

        uploaded_evidence = client.post(
            "/auth/onboarding/verification-documents",
            headers=headers,
            data={
                "document_type": "certificate_of_incorporation",
                "file": (BytesIO(b"%PDF-1.7\ncertificate"), "certificate.pdf", "application/pdf"),
            },
            content_type="multipart/form-data",
        )
        assert uploaded_evidence.status_code == 201, uploaded_evidence.get_data(as_text=True)
        evidence_id = uploaded_evidence.get_json()["document"]["id"]
        evidence_list = client.get(
            "/auth/onboarding/verification-documents",
            headers=headers,
        )
        assert evidence_list.status_code == 200
        assert len(evidence_list.get_json()["documents"]) == 1
        assert "encrypted_content" not in evidence_list.get_json()["documents"][0]
        with SessionLocal() as session:
            stored_document = session.query(advanced_features.OnboardingEvidenceDocument).filter_by(
                id=evidence_id,
                tenant_id=tenant_id,
                user_id=saved_account.id,
            ).one()
            assert stored_document.encrypted_content is None
            assert stored_document.r2_key.startswith(f"orgs/{tenant_id}/documents/")
            assert r2_store.objects[stored_document.r2_key] == b"%PDF-1.7\ncertificate"

        deleted_evidence = client.delete(
            f"/auth/onboarding/verification-documents/{evidence_id}",
            headers=headers,
        )
        assert deleted_evidence.status_code == 200
        assert client.get(
            "/auth/onboarding/verification-documents",
            headers=headers,
        ).get_json()["documents"] == []
        uploaded_evidence = client.post(
            "/auth/onboarding/verification-documents",
            headers=headers,
            data={
                "document_type": "certificate_of_incorporation",
                "file": (BytesIO(b"%PDF-1.7\ncertificate"), "certificate.pdf", "application/pdf"),
            },
            content_type="multipart/form-data",
        )
        assert uploaded_evidence.status_code == 201, uploaded_evidence.get_data(as_text=True)
        incomplete_verification = client.post(
            "/auth/onboarding/verification/submit",
            headers=headers,
            json={},
        )
        assert incomplete_verification.status_code == 422
        assert incomplete_verification.get_json()["error"]["code"] == "onboarding_verification_incomplete"
        for document_type, filename in (
            ("memorandum_articles", "memorandum.pdf"),
            ("beneficial_ownership_disclosure", "ownership.pdf"),
        ):
            uploaded_required_document = client.post(
                "/auth/onboarding/verification-documents",
                headers=headers,
                data={
                    "document_type": document_type,
                    "file": (BytesIO(b"%PDF-1.7\nrequired evidence"), filename, "application/pdf"),
                },
                content_type="multipart/form-data",
            )
            assert uploaded_required_document.status_code == 201, uploaded_required_document.get_data(as_text=True)
        saved_ownership_before_submission = client.post(
            "/auth/onboarding/progress",
            headers=headers,
            json={"current_step": "ownership", "data": {"terms_accepted": True}},
        )
        assert saved_ownership_before_submission.status_code == 200, saved_ownership_before_submission.get_data(as_text=True)
        saved_verification_without_people = client.post(
            "/auth/onboarding/progress",
            headers=headers,
            json={"current_step": "verification", "data": {"verification_people": []}},
        )
        assert saved_verification_without_people.status_code == 200
        assert saved_verification_without_people.get_json()["data"]["verification_people"] == []
        with SessionLocal() as session:
            persisted_onboarding = session.query(UserAccount).filter_by(
                email=email,
                tenant_id=tenant_id,
            ).one().attributes["onboarding"]
            assert persisted_onboarding["required"] is True
            assert advanced_features.decrypt_value(
                persisted_onboarding["data"]["verification_people"],
            ) == []
        import background_tasks
        import onboarding_verification_worker
        from onboarding_verification_worker import process_onboarding_verification

        monkeypatch.setattr(onboarding_verification_worker, "create_r2_storage", lambda: r2_store)
        enqueued_verification_jobs = []
        monkeypatch.setattr(
            background_tasks,
            "enqueue_onboarding_verification",
            lambda tenant, user, job_id: (
                enqueued_verification_jobs.append((tenant, user, job_id)),
                {"status": "queued", "job_id": f"onboarding-verification-{job_id}"},
            )[1],
        )
        distributed_auth_rate_limiter.reset(
            f"user_{saved_account.id}",
            "auth_onboarding_verification_submit",
        )
        submitted_verification = client.post(
            "/auth/onboarding/verification/submit",
            headers=headers,
            json={},
        )
        assert submitted_verification.status_code == 202, submitted_verification.get_data(as_text=True)
        submitted_verification_body = submitted_verification.get_json()
        assert submitted_verification_body["status"] == "pending"
        repeated_verification_submission = client.post(
            "/auth/onboarding/verification/submit",
            headers=headers,
            json={},
        )
        assert repeated_verification_submission.status_code == 202
        assert repeated_verification_submission.get_json()["job_id"] == submitted_verification_body["job_id"]
        assert len(enqueued_verification_jobs) == 2
        saved_ownership_while_processing = client.post(
            "/auth/onboarding/progress",
            headers=headers,
            json={"current_step": "ownership", "data": {"terms_accepted": True}},
        )
        assert saved_ownership_while_processing.status_code == 200, saved_ownership_while_processing.get_data(as_text=True)

        process_onboarding_verification(
            tenant_id,
            saved_account.id,
            submitted_verification_body["job_id"],
        )
        processed_verification = client.get("/auth/onboarding/verification", headers=headers)
        assert processed_verification.status_code == 200
        assert processed_verification.get_json()["status"] == "review_required"
        processed_checks = {
            check["type"]: check["status"]
            for check in processed_verification.get_json()["checks"]
        }
        assert processed_checks["document_authenticity"] == "review_required"
        assert processed_checks["manual_review"] == "pending"
        saved_sources_while_review_pending = client.post(
            "/auth/onboarding/progress",
            headers=headers,
            json={"current_step": "sources", "data": {"terms_accepted": True}},
        )
        assert saved_sources_while_review_pending.status_code == 200, saved_sources_while_review_pending.get_data(as_text=True)

        reviewer_id = f"reviewer_{uuid.uuid4().hex}"
        with SessionLocal() as session:
            session.add(UserAccount(
                id=reviewer_id,
                tenant_id=tenant_id,
                username=reviewer_id,
                roles=["owner"],
                status="active",
                authorization_version=1,
            ))
            session.commit()
        reviewer_token = AuthRBAC.generate_token(
            user_id=reviewer_id,
            username=reviewer_id,
            tenant_id=tenant_id,
            roles=["owner"],
        )
        reviewer_headers = {"Authorization": f"Bearer {reviewer_token}"}
        review_queue = client.get(
            "/auth/review/onboarding-verification",
            headers=reviewer_headers,
        )
        assert review_queue.status_code == 200, review_queue.get_data(as_text=True)
        queue_items = review_queue.get_json()["items"]
        assert [item["job_id"] for item in queue_items] == [submitted_verification_body["job_id"]]
        review_job_id = submitted_verification_body["job_id"]
        review_details = client.get(
            f"/auth/review/onboarding-verification/{review_job_id}",
            headers=reviewer_headers,
        )
        assert review_details.status_code == 200, review_details.get_data(as_text=True)
        assert review_details.get_json()["profile"]["verification_people"] == []
        assert review_details.get_json()["profile"]["ownership_records"] == [{
            "id": "owner-1",
            "owner_type": "individual",
            "name": "Amina Njeri",
            "relationship": "Shareholder",
            "percentage": "60",
            "voting_rights": "60",
            "control_basis": "Equity",
            "directness": "direct",
            "parent_entity": "",
            "country": "KE",
            "evidence": "Share register",
        }]
        assert review_details.get_json()["profile"]["authorized_representatives"] == [{
            "id": "representative-1",
            "name": "Amina Njeri",
            "role": "Finance lead",
            "email": "amina@example.com",
            "phone": "+254712345678",
            "permissions": ["View reports"],
            "authority_basis": "Board resolution",
        }]
        review_document_id = review_details.get_json()["documents"][0]["id"]
        review_document = client.get(
            f"/auth/review/onboarding-verification/{review_job_id}/documents/{review_document_id}",
            headers=reviewer_headers,
        )
        assert review_document.status_code == 200
        assert review_document.data.startswith(b"%PDF-")
        assert review_document.headers["Content-Disposition"].startswith("attachment;")
        assert review_document.headers["Cache-Control"] == "private, no-store"
        idempotency_key = f"manual-review-{uuid.uuid4().hex}"
        invalid_review_decision = client.post(
            f"/auth/review/onboarding-verification/{review_job_id}",
            headers={**reviewer_headers, "Idempotency-Key": f"bad-{uuid.uuid4().hex}"},
            json={"decision": ["approve"], "reason": "Invalid decision shape."},
        )
        assert invalid_review_decision.status_code == 400
        review_decision = client.post(
            f"/auth/review/onboarding-verification/{review_job_id}",
            headers={**reviewer_headers, "Idempotency-Key": idempotency_key},
            json={"decision": "approve", "reason": "Evidence reviewed against the submitted profile."},
        )
        assert review_decision.status_code == 200, review_decision.get_data(as_text=True)
        assert review_decision.get_json()["status"] == "verified"
        repeated_review_decision = client.post(
            f"/auth/review/onboarding-verification/{review_job_id}",
            headers={**reviewer_headers, "Idempotency-Key": idempotency_key},
            json={"decision": "approve", "reason": "Evidence reviewed against the submitted profile."},
        )
        assert repeated_review_decision.status_code == 200
        assert repeated_review_decision.get_json()["status"] == "verified"
        conflicting_review_retry = client.post(
            f"/auth/review/onboarding-verification/{review_job_id}",
            headers={**reviewer_headers, "Idempotency-Key": idempotency_key},
            json={"decision": "approve", "reason": "Different request under the same key."},
        )
        assert conflicting_review_retry.status_code == 409
        assert client.get(
            "/auth/review/onboarding-verification",
            headers=reviewer_headers,
        ).get_json()["items"] == []
        assert client.get("/auth/onboarding/verification", headers=headers).get_json()["status"] == "verified"
        other_reviewer_id = f"other_reviewer_{uuid.uuid4().hex}"
        with SessionLocal() as session:
            session.add(UserAccount(
                id=other_reviewer_id,
                tenant_id=f"other-{tenant_id}",
                username=other_reviewer_id,
                roles=["owner"],
                status="active",
                authorization_version=1,
            ))
            session.commit()
        other_reviewer_token = AuthRBAC.generate_token(
            user_id=other_reviewer_id,
            username=other_reviewer_id,
            tenant_id=f"other-{tenant_id}",
            roles=["owner"],
        )
        cross_tenant_review = client.get(
            f"/auth/review/onboarding-verification/{review_job_id}",
            headers={"Authorization": f"Bearer {other_reviewer_token}"},
        )
        assert cross_tenant_review.status_code == 404
        cross_tenant_document = client.get(
            f"/auth/review/onboarding-verification/{review_job_id}/documents/{review_document_id}",
            headers={"Authorization": f"Bearer {other_reviewer_token}"},
        )
        assert cross_tenant_document.status_code == 404
        with SessionLocal() as session:
            persisted_review = session.query(OnboardingVerificationReview).filter_by(
                tenant_id=tenant_id,
                job_id=review_job_id,
                idempotency_key=idempotency_key,
            ).one()
            assert persisted_review.decision == "approve"
            assert persisted_review.reviewer_user_id == reviewer_id
            session.query(OnboardingVerificationReview).filter_by(
                tenant_id=tenant_id,
                job_id=review_job_id,
            ).delete()
            session.query(UserAccount).filter(
                UserAccount.id.in_([reviewer_id, other_reviewer_id]),
            ).delete(synchronize_session=False)
            session.commit()

        saved_use = client.post(
            "/auth/onboarding/progress",
            headers=headers,
            json={
                "current_step": "use",
                "data": {
                    "use_cases": ["M-Pesa transaction reconciliation", "Financial reporting"],
                    "monthly_volume": "25000",
                    "reconciliation_method": "Spreadsheets",
                },
            },
        )
        assert saved_use.status_code == 200, saved_use.get_data(as_text=True)
        assert saved_use.get_json()["current_step"] == "use"

        service_selection_progress = client.post(
            "/auth/onboarding/progress",
            headers=headers,
            json={
                "current_step": "security",
                "data": {
                    "selected_service_ids": ["data_quality_checks"],
                    "selected_source_ids": ["mpesa"],
                },
            },
        )
        assert service_selection_progress.status_code == 200
        assert service_selection_progress.get_json()["current_step"] == "security"

        saved_review = client.post(
            "/auth/onboarding/progress",
            headers=headers,
            json={"current_step": "review", "data": {"terms_accepted": True}},
        )
        assert saved_review.status_code == 200, saved_review.get_data(as_text=True)
        assert saved_review.get_json()["current_step"] == "review"

        for onboarding_step in (
            "verification",
            "sources",
            "reconciliation",
            "security",
            "review",
        ):
            saved_stage = client.post(
                "/auth/onboarding/progress",
                headers=headers,
                json={
                    "current_step": onboarding_step,
                    "data": {
                        "terms_accepted": True,
                        **({"reconciliation_method": ""} if onboarding_step == "reconciliation" else {}),
                    },
                },
            )
            assert saved_stage.status_code == 200, saved_stage.get_data(as_text=True)
            assert saved_stage.get_json()["current_step"] == onboarding_step

        legacy_ownership_stage = client.post(
            "/auth/onboarding/progress",
            headers=headers,
            json={"current_step": "ownership", "data": {"terms_accepted": True}},
        )
        assert legacy_ownership_stage.status_code == 200, legacy_ownership_stage.get_data(as_text=True)
        assert legacy_ownership_stage.get_json()["current_step"] == "sources"
        with SessionLocal() as session:
            onboarding_account = session.query(UserAccount).filter_by(
                email=email,
                tenant_id=tenant_id,
            ).one()
            account_attributes = dict(onboarding_account.attributes or {})
            legacy_onboarding = dict(account_attributes["onboarding"])
            legacy_onboarding["current_step"] = "ownership"
            account_attributes["onboarding"] = legacy_onboarding
            onboarding_account.attributes = account_attributes
            session.commit()
        legacy_onboarding_status = client.get("/auth/onboarding", headers=headers)
        assert legacy_onboarding_status.status_code == 200
        assert legacy_onboarding_status.get_json()["current_step"] == "sources"

        duplicate_completion_id = f"org_{uuid.uuid4().hex[:12]}"
        with SessionLocal() as session:
            session.add(Organization(
                id=duplicate_completion_id,
                tenant_id=tenant_id,
                name="Existing Acme at completion",
                slug=f"existing-{uuid.uuid4().hex[:8]}",
                owner_user_id="existing-owner",
                settings={"registration_number": "c123456"},
            ))
            session.commit()
        try:
            duplicate_completion = client.post("/auth/onboarding/complete", headers=headers, json={})
        finally:
            with SessionLocal() as session:
                session.query(Organization).filter_by(id=duplicate_completion_id).delete()
                session.commit()
        assert duplicate_completion.status_code == 409
        assert duplicate_completion.get_json()["error"]["code"] == "duplicate_organization"

        with SessionLocal() as session:
            account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
            onboarding = dict(account.attributes["onboarding"])
            onboarding.pop("kra_pin_validation", None)
            account.attributes = {**account.attributes, "onboarding": onboarding}
            session.commit()
        missing_kra_validation = client.post("/auth/onboarding/complete", headers=headers, json={})
        assert missing_kra_validation.status_code == 422
        assert missing_kra_validation.get_json()["error"]["code"] == "kra_pin_verification_required"
        kra_verification = client.post(
            "/auth/onboarding/kra-pin/verify",
            headers=headers,
            json={"tax_identifier": "P000594487J"},
        )
        assert kra_verification.status_code == 200

        with SessionLocal() as session:
            account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
            onboarding = dict(account.attributes["onboarding"])
            onboarding_data = dict(onboarding["data"])
            onboarding_data.update({
                "selected_service_ids": ["data_quality_checks"],
                "selected_source_ids": ["mpesa"],
                "financial_source_configurations": {
                    "mpesa": {
                        "display_name": "Main Till",
                        "account_type": "Till",
                        "currency": "KES",
                    },
                },
            })
            onboarding["data"] = onboarding_data
            account.attributes = {**account.attributes, "onboarding": onboarding}
            session.commit()
        completed = client.post("/auth/onboarding/complete", headers=headers, json={})
        assert completed.status_code == 200, completed.get_data(as_text=True)
        assert completed.get_json()["onboarding_required"] is False
        with SessionLocal() as session:
            organization = session.query(Organization).filter_by(
                id=completed.get_json()["organization_id"],
                tenant_id=tenant_id,
            ).one()
            assert organization.settings["selected_source_ids"] == ["mpesa"]
            assert organization.settings["selected_service_ids"] == ["data_quality_checks"]
            assert organization.settings["financial_source_configurations"] == {
                "mpesa": {
                    "display_name": "Main Till",
                    "account_type": "Till",
                    "currency": "KES",
                },
            }
        repeated_completion = client.post("/auth/onboarding/complete", headers=headers, json={})
        assert repeated_completion.status_code == 200, repeated_completion.get_data(as_text=True)
        assert repeated_completion.get_json()["organization_id"] == completed.get_json()["organization_id"]
        verification = client.get("/auth/onboarding/verification", headers=headers)
        assert verification.status_code == 200, verification.get_data(as_text=True)
        verification_body = verification.get_json()
        assert verification_body["status"] == "verification_unavailable"
        assert verification_body["policy_version"]
        assert any(check["type"] == "business_registry" for check in verification_body["checks"])
        assert all("evidence_reference" not in check for check in verification_body["checks"])
        submitted_verification = client.post(
            "/auth/onboarding/verification/submit",
            headers=headers,
            json={},
        )
        assert submitted_verification.status_code == 200, submitted_verification.get_data(as_text=True)
        assert submitted_verification.get_json()["status"] == "verification_unavailable"

        with SessionLocal() as session:
            account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
            assert account.attributes["onboarding"]["required"] is False
            assert account.attributes["onboarding"]["data"]["use_cases"] == [
                "M-Pesa transaction reconciliation",
                "Financial reporting",
            ]
            assert account.attributes["onboarding"]["data"]["organization_type_other"] == "Community savings cooperative"
            assert account.attributes["onboarding"]["data"]["industry_other"] == "Community-based financial services"
            organization = session.query(Organization).filter_by(
                tenant_id=tenant_id,
                id=account.attributes["onboarding"]["organization_id"],
            ).one()
            assert organization.name == "Acme Finance"
            assert organization.settings["organization_logo"] == "data:image/png;base64,iVBORw0KGgo="
            assert organization.settings["organization_type"] == "Community savings cooperative"
            assert organization.settings["industry"] == "Community-based financial services"
            assert organization.settings["registration_number"] == "C123456"
            assert organization.settings["tax_identifier"] == "P000594487J"
            assert organization.settings["employee_count"] == "25"
            assert organization.settings["branch_count"] == "3"
            assert organization.settings["primary_contact_phone"] == "+254700000001"
            assert organization.settings["physical_address"] == "Finance House"
            assert organization.settings["verification_status"] == "verification_unavailable"
            case = session.query(OrganizationVerificationCase).filter_by(
                tenant_id=tenant_id,
                organization_id=organization.id,
            ).one()
            assert case.status == "verification_unavailable"
            assert session.query(OrganizationVerificationCheck).filter_by(
                tenant_id=tenant_id,
                case_id=case.id,
            ).count() >= 3
            assert organization.settings["default_currency"] == "KES"
            assert organization.owner_user_id == account.id
            assert organization.slug == "acme-finance-onboarding"
            memberships = session.query(OrganizationMembership).filter_by(
                tenant_id=tenant_id,
                user_id=account.id,
                organization_id=organization.id,
            ).all()
            assert len(memberships) == 1
            assert memberships[0].role == "owner"
    finally:
        with SessionLocal() as session:
            session.query(PaymentProvider).filter_by(
                tenant_id=tenant_id,
                name="Verified test Daraja",
            ).delete(synchronize_session=False)
            account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one_or_none()
            if account is not None:
                onboarding = (account.attributes or {}).get("onboarding") or {}
                organization_id = onboarding.get("organization_id")
                session.query(OrganizationMembership).filter_by(tenant_id=tenant_id, user_id=account.id).delete(synchronize_session=False)
                if organization_id:
                    verification_case = session.query(OrganizationVerificationCase).filter_by(
                        tenant_id=tenant_id,
                        organization_id=organization_id,
                    ).one_or_none()
                    if verification_case is not None:
                        session.query(OrganizationVerificationReview).filter_by(
                            tenant_id=tenant_id,
                            case_id=verification_case.id,
                        ).delete(synchronize_session=False)
                        session.query(OrganizationVerificationCheck).filter_by(
                            tenant_id=tenant_id,
                            case_id=verification_case.id,
                        ).delete(synchronize_session=False)
                        session.delete(verification_case)
                        session.flush()
                    session.query(Organization).filter(
                        Organization.tenant_id == tenant_id,
                        Organization.id == organization_id,
                    ).delete(synchronize_session=False)
                    session.commit()
        _clean_user_email(email, tenant_id)


def test_refresh_rotation_and_reuse_revoke_the_entire_family(client):
    email = f"refresh-user-{uuid.uuid4().hex}@example.com"
    tenant_id = "refresh-tenant"
    registration = post_public_registration(
        client,
        app,
        {"username": "refresh-user", "email": email, "password": "StrongPass123!", "tenant_id": tenant_id},
    )
    assert registration.status_code == 201
    tenant_id = registration.get_json()["user"]["tenant_id"]
    assert client.post(
        "/auth/verify-email",
        json={"email": email, "token": registration.get_json()["verification_token"], "tenant_id": tenant_id},
    ).status_code == 200
    login = client.post(
        "/auth/login",
        json={
            "username": email,
            "password": "StrongPass123!",
            "tenant_id": tenant_id,
            "device_id": "refresh-device",
        },
    )
    assert login.status_code == 401
    login_challenge = login.get_json()["error"]
    assert login_challenge["code"] == "LOGIN_EMAIL_MFA_REQUIRED"
    assert login_challenge["verification_code"]
    verified_login = client.post(
        "/auth/login/email-otp/verify",
        json={
            "challenge_id": login_challenge["loginChallengeId"],
            "code": login_challenge["verification_code"],
            "tenant_id": tenant_id,
        },
    )
    assert verified_login.status_code == 200, verified_login.get_data(as_text=True)
    original = verified_login.get_json()["refresh_token"]

    rotation = AuthRBAC.rotate_refresh_token(original, device_id="refresh-device")
    assert rotation is not None
    _, replacement = rotation
    assert AuthRBAC.verify_refresh_token(original) is None
    assert AuthRBAC.verify_refresh_token(replacement) is not None

    assert AuthRBAC.rotate_refresh_token(original, device_id="refresh-device") is None
    assert AuthRBAC.verify_refresh_token(replacement) is None

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        session.query(RefreshTokenRecord).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(UserSession).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(PasswordResetState).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(PasswordHistory).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(PasswordCredential).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(UserIdentity).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
        session.delete(account)
        session.commit()


@pytest.mark.parametrize(
    ("refresh_endpoint", "grant_type"),
    [
        ("/auth/refresh", None),
        ("/auth/sso/oidc/token", "refresh_token"),
    ],
)
def test_refreshed_access_token_is_revoked_with_its_session(client, refresh_endpoint, grant_type):
    email = f"refresh-session-{uuid.uuid4().hex}@example.com"
    tenant_id = "refresh-session-tenant"
    registration = post_public_registration(
        client,
        app,
        {
            "username": email.split("@", 1)[0],
            "email": email,
            "password": "StrongPass123!",
            "tenant_id": tenant_id,
        },
    )
    assert registration.status_code == 201
    tenant_id = registration.get_json()["user"]["tenant_id"]
    assert client.post(
        "/auth/verify-email",
        json={"email": email, "token": registration.get_json()["verification_token"], "tenant_id": tenant_id},
    ).status_code == 200

    login = _login_and_verify_email_otp(
        client,
        {
            "username": email,
            "password": "StrongPass123!",
            "tenant_id": tenant_id,
            "device_id": "refresh-device",
        },
    )
    assert login.status_code == 200
    login_data = login.get_json()
    refresh_payload = {
        "refresh_token": login_data["refresh_token"],
        "device_id": "refresh-device",
    }
    if grant_type:
        refresh_payload["grant_type"] = grant_type
    refresh = client.post(refresh_endpoint, json=refresh_payload)

    assert refresh.status_code == 200
    refreshed_access_token = refresh.get_json()["access_token"]
    assert client.get(
        "/auth/verify",
        headers={"Authorization": f"Bearer {refreshed_access_token}"},
    ).status_code == 200

    revoked = client.post(
        f"/auth/sessions/{login_data['session_id']}/revoke",
        headers={"Authorization": f"Bearer {login_data['access_token']}"},
        json={},
    )
    assert revoked.status_code == 200
    assert client.get(
        "/auth/verify",
        headers={"Authorization": f"Bearer {refreshed_access_token}"},
    ).status_code == 401

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        session.query(RefreshTokenRecord).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(UserSession).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(PasswordResetState).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(PasswordHistory).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(PasswordCredential).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(UserIdentity).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
        session.delete(account)
        session.commit()


def test_password_reset_and_lockout(client, monkeypatch):
    email = "resetuser@example.com"
    tenant_id = "test-tenant"
    monkeypatch.setenv("PESAGUARD_LOGIN_ACCOUNT_RATE_LIMIT", "100")
    monkeypatch.setenv("PESAGUARD_LOGIN_IP_RATE_LIMIT", "100")
    monkeypatch.setenv("PESAGUARD_LOGIN_DEVICE_RATE_LIMIT", "100")
    _clean_user_email(email, tenant_id)
    registration = post_public_registration(
        client,
        app,
        {"username": "resetuser", "email": email, "password": "OriginalPass123!", "tenant_id": tenant_id},
    ).get_json()
    tenant_id = registration["user"]["tenant_id"]
    assert client.post(
        "/auth/verify-email",
        json={"email": email, "token": registration["verification_token"], "tenant_id": tenant_id},
    ).status_code == 200

    clock = [datetime.now(timezone.utc)]
    monkeypatch.setattr(advanced_features, "_now_utc", lambda: clock[0])
    for _ in range(20):
        response = client.post(
            "/auth/login",
            json={"username": email, "password": "WrongPass123!", "tenant_id": tenant_id},
        )
        assert response.status_code == 401
        assert response.get_json()["error"] == "invalid_credentials"
        clock[0] += timedelta(seconds=60)
        with SessionLocal() as session:
            account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
            if account.status == "locked":
                break
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        assert account.status == "locked"
    assert client.post(
        "/auth/login",
        json={"username": email, "password": "OriginalPass123!", "tenant_id": tenant_id},
    ).status_code == 401

    reset_request = client.post("/auth/password-reset/request", json={"email": email, "tenant_id": tenant_id})
    reset_confirm = client.post(
        "/auth/password-reset/confirm",
        json={"email": email, "token": reset_request.get_json()["reset_token"], "new_password": "NewPass45678!", "tenant_id": tenant_id},
    )
    assert reset_confirm.status_code == 200
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        assert account.status == "active"
        assert account.attributes["failed_login_count"] == 0
        assert "locked_until" not in account.attributes
    assert _login_and_verify_email_otp(
        client,
        {"username": email, "password": "NewPass45678!", "tenant_id": tenant_id},
    ).status_code == 200
    _clean_user_email(email, tenant_id)


def test_expired_password_and_reset_revoke_existing_session(client):
    email = "expireduser@example.com"
    tenant_id = "test-tenant"
    _clean_user_email(email, tenant_id)
    registration = post_public_registration(
        client,
        app,
        {"username": "expireduser", "email": email, "password": "OriginalPass123!", "tenant_id": tenant_id},
    ).get_json()
    tenant_id = registration["user"]["tenant_id"]
    assert client.post(
        "/auth/verify-email",
        json={"email": email, "token": registration["verification_token"], "tenant_id": tenant_id},
    ).status_code == 200
    login = _login_and_verify_email_otp(
        client,
        {"username": email, "password": "OriginalPass123!", "tenant_id": tenant_id, "device_id": "reset-device"},
    )
    assert login.status_code == 200
    old_token = login.get_json()["access_token"]
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        credential = session.query(PasswordCredential).filter_by(user_id=account.id, tenant_id=tenant_id, status="ACTIVE").one()
        credential.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        session.commit()
    expired = client.post("/auth/login", json={"username": email, "password": "OriginalPass123!", "tenant_id": tenant_id})
    assert expired.status_code == 403
    assert expired.get_json()["error"] == "password_expired"
    reset_request = client.post("/auth/password-reset/request", json={"email": email, "tenant_id": tenant_id})
    reset_confirm = client.post(
        "/auth/password-reset/confirm",
        json={"email": email, "token": reset_request.get_json()["reset_token"], "new_password": "NewPass45678!", "tenant_id": tenant_id},
    )
    assert reset_confirm.status_code == 200
    assert client.get("/auth/verify", headers={"Authorization": f"Bearer {old_token}"}).status_code == 401
    _clean_user_email(email, tenant_id)


def test_totp_recovery_email_and_reset_workflow(client, monkeypatch):
    _set_environment(monkeypatch, "development")
    service = advanced_features.email_service
    monkeypatch.setattr(service, "email_provider", "resend")
    monkeypatch.setattr(service, "resend_client", ResendEmailClient(api_key="re_test_key"))
    monkeypatch.setattr(service, "from_email", "no-reply@pesaguard.co.ke")
    delivered_messages = []
    monkeypatch.setattr(
        service,
        "_send_email",
        lambda recipient, subject, html, text, **kwargs: (
            delivered_messages.append((recipient, subject, text)) or (True, None)
        ),
    )
    email = f"mfauser-{uuid.uuid4().hex}@example.com"
    tenant_id = "test-tenant"
    _clean_user_email(email, tenant_id)

    registration_response = post_public_registration(
        client,
        app,
        {"username": "mfauser", "email": email, "password": "OriginalPass123!", "tenant_id": tenant_id},
    )
    registration = registration_response.get_json()
    tenant_id = registration["user"]["tenant_id"]
    if "verification_token" not in registration:
        verification_match = re.search(
            r"Your PesaGuard verification code is: (\d{6})",
            delivered_messages[-1][2],
        )
        assert verification_match
        registration["verification_token"] = verification_match.group(1)
    verification = client.post(
        "/auth/verify-email",
        json={"email": email, "token": registration["verification_token"], "tenant_id": tenant_id},
    )
    assert verification.status_code == 200
    token = verification.get_json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    enrollment = client.post("/auth/mfa/enroll", headers=headers, json={})
    assert enrollment.status_code == 201, enrollment.get_data(as_text=True)
    enrollment_body = enrollment.get_json()
    secret = enrollment_body["secret"]
    recovery_code = enrollment_body["recovery_codes"][0]

    enabled = client.post(
        "/auth/mfa/enroll/verify",
        headers=headers,
        json={"code": _totp_code(secret)},
    )
    assert enabled.status_code == 200, enabled.get_data(as_text=True)

    missing_mfa = client.post(
        "/auth/login",
        json={"username": email, "password": "OriginalPass123!", "tenant_id": tenant_id},
    )
    assert missing_mfa.status_code == 401
    login_challenge = missing_mfa.get_json()["error"]
    assert login_challenge["code"] == "LOGIN_EMAIL_MFA_REQUIRED"
    assert login_challenge["loginChallengeId"]
    login_code = login_challenge.get("verification_code")
    if not login_code:
        login_code_match = re.search(r"sign-in verification code is (\d{6})", delivered_messages[-1][2])
        assert login_code_match
        assert "expires in 5 minutes" in delivered_messages[-1][2]
        login_code = login_code_match.group(1)
    assert login_code

    recovery_login = client.post(
        "/auth/login",
        json={"username": email, "password": "OriginalPass123!", "tenant_id": tenant_id, "recovery_code": recovery_code},
    )
    assert recovery_login.status_code == 401
    assert recovery_login.get_json()["error"]["code"] == "LOGIN_EMAIL_MFA_REQUIRED"
    assert "access_token" not in recovery_login.get_json()

    reused_recovery = client.post(
        "/auth/login",
        json={"username": email, "password": "OriginalPass123!", "tenant_id": tenant_id, "recovery_code": recovery_code},
    )
    assert reused_recovery.status_code == 401
    assert "access_token" not in reused_recovery.get_json()

    verified_login = client.post(
        "/auth/login/email-otp/verify",
        json={
            "challenge_id": login_challenge["loginChallengeId"],
            "code": login_code,
            "tenant_id": tenant_id,
        },
    )
    assert verified_login.status_code == 200, verified_login.get_data(as_text=True)
    headers = {"Authorization": f"Bearer {verified_login.get_json()['access_token']}"}

    email_challenge = client.post("/auth/mfa/email/request", headers=headers, json={})
    assert email_challenge.status_code == 201, email_challenge.get_data(as_text=True)
    email_body = email_challenge.get_json()
    assert "verification_code" not in email_body
    email_code_match = re.search(r"verification code is (\d{6})", delivered_messages[-1][2])
    assert email_code_match
    email_verified = client.post(
        "/auth/mfa/email/verify",
        headers=headers,
        json={"challenge_id": email_body["challenge_id"], "code": email_code_match.group(1)},
    )
    assert email_verified.status_code == 200
    assert email_verified.get_json()["verified"] is True

    reset_request = client.post("/auth/mfa/reset/request", headers=headers, json={})
    assert reset_request.status_code == 201
    reset_body = reset_request.get_json()
    assert "verification_code" not in reset_body
    reset_code_match = re.search(r"MFA reset code is (\d{6})", delivered_messages[-1][2])
    assert reset_code_match
    reset_confirm = client.post(
        "/auth/mfa/reset/confirm",
        headers=headers,
        json={"challenge_id": reset_body["challenge_id"], "code": reset_code_match.group(1)},
    )
    assert reset_confirm.status_code == 200, reset_confirm.get_data(as_text=True)

    after_reset = client.post(
        "/auth/login",
        json={"username": email, "password": "OriginalPass123!", "tenant_id": tenant_id},
    )
    assert after_reset.status_code == 401
    after_reset_challenge = after_reset.get_json()["error"]
    assert after_reset_challenge["code"] == "LOGIN_EMAIL_MFA_REQUIRED"
    after_reset_code_match = re.search(
        r"sign-in verification code is (\d{6})",
        delivered_messages[-1][2],
    )
    assert after_reset_code_match
    after_reset_verified = client.post(
        "/auth/login/email-otp/verify",
        json={
            "challenge_id": after_reset_challenge["loginChallengeId"],
            "code": after_reset_code_match.group(1),
            "tenant_id": tenant_id,
        },
    )
    assert after_reset_verified.status_code == 200

    _clean_user_email(email, tenant_id)
