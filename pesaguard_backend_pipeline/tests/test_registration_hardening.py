from datetime import datetime, timedelta, timezone

import pytest

import app_4_advanced_features as advanced_features
import rate_limiter as rate_limiter_module
import pesaguard_backend_pipeline.rate_limiter as package_rate_limiter_module
import pesaguard_backend_pipeline.rate_limiter as rate_limiter_module
from test_config import configure_test_database

configure_test_database()

from action_audit import ActionAuditEntry
from app_4_advanced_features import SessionLocal, app
from models import EmailNotification, PasswordlessChallenge, UserAccount, UserIdentity
from communications.mailer import MailResult
from communications.models import CommunicationOtpChallenge

TEST_PASSWORD = "Tamarind-Cobalt-451!Quartz"


@pytest.fixture(autouse=True)
def reset_registration_rate_limit():
    with rate_limiter_module._memory_limiter._lock:
        rate_limiter_module._memory_limiter.buckets.clear()
        rate_limiter_module._memory_limiter.distinct_values.clear()
        rate_limiter_module._memory_limiter.distinct_reservations.clear()
    yield
    with rate_limiter_module._memory_limiter._lock:
        rate_limiter_module._memory_limiter.buckets.clear()


@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


@pytest.fixture(autouse=True)
def mock_transactional_email_delivery(monkeypatch):
    def accepted(**_kwargs):
        return MailResult(True, message_id="mock-email")

    for mailer_name in (
        "send_verification_otp_email",
        "send_resend_otp_email",
        "send_welcome_onboarding_email",
        "send_new_login_detected_email",
        "send_excess_otp_attempts_email",
    ):
        monkeypatch.setattr(advanced_features, mailer_name, accepted)


@pytest.fixture(autouse=True)
def reset_registration_resend_limiter():
    limiter = rate_limiter_module._memory_limiter
    with limiter._lock:
        limiter.buckets.clear()
        limiter.distinct_values.clear()
        limiter.distinct_reservations.clear()
    yield
    with limiter._lock:
        limiter.buckets.clear()
        limiter.distinct_values.clear()
        limiter.distinct_reservations.clear()


def _reset_registration_route_limiter():
    for limiter in (
        rate_limiter_module._memory_limiter,
        package_rate_limiter_module._memory_limiter,
    ):
        with limiter._lock:
            limiter.buckets.clear()
            limiter.distinct_values.clear()
            limiter.distinct_reservations.clear()


def _clean(email: str, tenant_id: str = "default"):
    with SessionLocal() as session:
        accounts = session.query(UserAccount).filter_by(tenant_id=tenant_id).all()
        user_ids = [account.id for account in accounts if account.email == email]
        if user_ids:
            session.query(PasswordlessChallenge).filter(PasswordlessChallenge.user_id.in_(user_ids)).delete(synchronize_session=False)
        session.query(CommunicationOtpChallenge).filter_by(
            tenant_id=tenant_id,
            recipient=email,
        ).delete(synchronize_session=False)
        session.query(EmailNotification).filter_by(recipient_email=email).delete(synchronize_session=False)
        session.query(UserIdentity).filter_by(email=email, tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).delete(synchronize_session=False)
        session.commit()


def _expire_resend_cooldown(email: str, tenant_id: str):
    with SessionLocal() as session:
        challenge = session.query(CommunicationOtpChallenge).filter_by(
            tenant_id=tenant_id,
            recipient=email,
            purpose="email_verification",
        ).order_by(CommunicationOtpChallenge.created_at.desc()).first()
        assert challenge is not None
        challenge.last_sent_at = datetime.now(timezone.utc) - timedelta(seconds=61)
        session.commit()


def test_registration_normalization_pending_resend_and_existing_account_conflict(client):
    email = "register@example.com"
    tenant_id = "default"
    _clean(email)
    first = client.post(
        "/auth/register",
        json={"username": "register-user", "email": "  REGISTER@EXAMPLE.COM ", "password": TEST_PASSWORD, "tenant_id": tenant_id, "terms_accepted": True},
    )
    assert first.status_code == 201, first.get_data(as_text=True)
    token = first.get_json()["verification_token"]
    first_challenge_id = first.get_json()["verificationSessionId"]

    duplicate_pending = client.post(
        "/auth/register",
        json={
            "username": "register-user-updated",
            "email": email,
            "password": "UpdatedPass123!",
            "tenant_id": tenant_id,
            "terms_accepted": True,
            "display_name": "Updated Name",
        },
    )
    assert duplicate_pending.status_code == 200
    assert duplicate_pending.get_json()["status"] == "UNVERIFIED_ACCOUNT_RESUMED"
    assert duplicate_pending.get_json()["cooldownSeconds"] > 0
    assert duplicate_pending.get_json()["verificationSessionId"] == first_challenge_id

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        identity = session.query(UserIdentity).filter_by(email=email, tenant_id=tenant_id).one()
        assert account.username == "register-user"
        assert identity.display_name == "register-user"

    _expire_resend_cooldown(email, tenant_id)
    resumed = client.post(
        "/auth/register",
        json={
            "username": "register-user-updated",
            "email": email,
            "password": "UpdatedPass123!",
            "tenant_id": tenant_id,
            "terms_accepted": True,
            "display_name": "Updated Name",
        },
    )
    assert resumed.status_code == 200
    assert resumed.get_json()["status"] == "UNVERIFIED_ACCOUNT_RESUMED"
    assert resumed.get_json()["verificationSessionId"] != first_challenge_id
    fresh_token = resumed.get_json()["verification_token"]
    assert client.post(
        "/auth/verify-email",
        json={
            "email": email,
            "token": token,
            "tenant_id": tenant_id,
            "terms_accepted": True,
            "verification_session_id": first_challenge_id,
        },
    ).status_code == 400
    assert client.post(
        "/auth/verify-email",
        json={
            "email": email,
            "token": fresh_token,
            "tenant_id": tenant_id,
            "terms_accepted": True,
            "verification_session_id": resumed.get_json()["verificationSessionId"],
        },
    ).status_code == 200

    with SessionLocal() as session:
        challenges_before_duplicate = session.query(CommunicationOtpChallenge).filter_by(
            tenant_id=tenant_id,
            recipient=email,
            purpose="email_verification",
        ).count()

    duplicate_active = client.post(
        "/auth/register",
        json={"username": "another-name", "email": email, "password": TEST_PASSWORD, "tenant_id": tenant_id, "terms_accepted": True},
    )
    assert duplicate_active.status_code == 409
    assert duplicate_active.get_json()["error"] == "EMAIL_ALREADY_VERIFIED"
    assert duplicate_active.get_json()["message"] == (
        "An account with this email already exists. Sign in to continue or reset your password."
    )
    existing_login = client.post(
        "/auth/login",
        json={
            "email": email,
            "password": "UpdatedPass123!",
            "tenant_id": tenant_id,
            "terms_accepted": True,
        },
    )
    assert existing_login.status_code == 200

    with SessionLocal() as session:
        identity = session.query(UserIdentity).filter_by(email=email, tenant_id=tenant_id).one()
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        assert identity.email == "register@example.com"
        assert identity.display_name == "Updated Name"
        assert account.username == "register-user-updated"
        assert account.status == "active"
        assert account.attributes["email_verified"] is True
        assert session.query(CommunicationOtpChallenge).filter_by(
            tenant_id=tenant_id,
            recipient=email,
            purpose="email_verification",
        ).count() == challenges_before_duplicate
        assert session.query(ActionAuditEntry).filter_by(action="registration.created", resource_id=identity.user_id).count() == 1
        assert session.query(ActionAuditEntry).filter_by(action="registration.duplicate", resource_id=identity.user_id).count() == 1

        account.status = "locked"
        session.commit()

    duplicate_locked = client.post(
        "/auth/register",
        json={"username": "another-name", "email": email, "password": TEST_PASSWORD, "tenant_id": tenant_id, "terms_accepted": True},
    )
    assert duplicate_locked.status_code == 409
    assert duplicate_locked.get_json()["error"] == "EMAIL_ALREADY_VERIFIED"
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        assert account.status == "locked"
        identity = session.query(UserIdentity).filter_by(email=email, tenant_id=tenant_id).one()
        assert session.query(ActionAuditEntry).filter_by(action="registration.duplicate", resource_id=identity.user_id).count() == 2

    _clean(email)


def test_registration_requires_and_records_terms_acceptance(client):
    email = "terms-register@example.com"
    _clean(email, "default")

    missing_acceptance = client.post(
        "/auth/register",
        json={
            "username": "terms-register",
            "email": email,
            "password": TEST_PASSWORD,
            "tenant_id": "untrusted-tenant",
        },
    )

    assert missing_acceptance.status_code == 400
    assert missing_acceptance.get_json()["error"] == "terms_acceptance_required"

    accepted = client.post(
        "/auth/register",
        json={
            "username": "terms-register",
            "email": email,
            "password": TEST_PASSWORD,
            "tenant_id": "untrusted-tenant",
            "terms_accepted": True,
        },
    )

    assert accepted.status_code == 201
    assert accepted.get_json()["user"]["tenant_id"] == "untrusted-tenant"
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id="untrusted-tenant").one()
        assert account.attributes["registration_terms_accepted"] is True
        assert account.attributes["registration_terms_accepted_at"]


def test_active_unverified_account_can_resend_without_being_marked_verified(client):
    email = "active-unverified@example.com"
    tenant_id = "default"
    _clean(email)
    registered = client.post(
        "/auth/register",
        json={
            "username": "active-unverified",
            "email": email,
            "password": TEST_PASSWORD,
            "tenant_id": tenant_id,
            "terms_accepted": True,
        },
    )
    assert registered.status_code == 201
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        account.status = "active"
        assert account.attributes["email_verified"] is False
        session.commit()

    _expire_resend_cooldown(email, tenant_id)
    resend = client.post("/auth/verify-email/resend", json={"email": email, "tenant_id": tenant_id, "terms_accepted": True})
    assert resend.status_code == 202
    assert resend.get_json()["delivery_status"] == "SENT"
    verification_code = resend.get_json()["verification_token"]

    invalid_code = "000000" if verification_code != "000000" else "000001"
    invalid = client.post(
        "/auth/verify-email",
        json={"email": email, "token": invalid_code, "tenant_id": tenant_id, "terms_accepted": True},
    )
    assert invalid.status_code == 400
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        assert account.attributes["email_verified"] is False

    verified = client.post(
        "/auth/verify-email",
        json={"email": email, "token": verification_code, "tenant_id": tenant_id, "terms_accepted": True},
    )
    assert verified.status_code == 200
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        assert account.attributes["email_verified"] is True
    _clean(email)


def test_honeypot_and_resend_single_use_attempt_limit(client, monkeypatch):
    email = "resend@example.com"
    tenant_id = "default"
    _clean(email)

    bot = client.post(
        "/auth/register",
        json={"username": "bot", "email": email, "password": TEST_PASSWORD, "tenant_id": tenant_id,
            "terms_accepted": True, "website": "https://bot.invalid"},
    )
    assert bot.status_code == 202
    with SessionLocal() as session:
        assert session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).count() == 0

    created = client.post(
        "/auth/register",
        json={"username": "resend-user", "email": email, "password": TEST_PASSWORD, "tenant_id": tenant_id, "terms_accepted": True},
    )
    assert created.status_code == 201
    old_token = created.get_json()["verification_token"]

    cooldown = client.post("/auth/verify-email/resend", json={"email": email, "tenant_id": tenant_id, "terms_accepted": True})
    assert cooldown.status_code == 429
    assert cooldown.get_json()["code"] == "COOLDOWN_ACTIVE"

    _expire_resend_cooldown(email, tenant_id)
    _reset_registration_route_limiter()
    resent = client.post("/auth/verify-email/resend", json={"email": email, "tenant_id": tenant_id, "terms_accepted": True})
    assert resent.status_code == 202, resent.get_data(as_text=True)
    new_token = resent.get_json()["verification_token"]
    assert new_token != old_token
    assert client.post("/auth/verify-email", json={"email": email, "token": old_token, "tenant_id": tenant_id, "terms_accepted": True}).status_code == 400

    failed_attempts = [
        client.post("/auth/verify-email", json={"email": email, "token": "wrong-token", "tenant_id": tenant_id, "terms_accepted": True})
        for _ in range(4)
    ]
    assert [response.status_code for response in failed_attempts] == [400, 400, 400, 423]
    assert client.post("/auth/verify-email", json={"email": email, "token": new_token, "tenant_id": tenant_id, "terms_accepted": True}).status_code == 423

    _clean(email)


def test_verification_delivery_failure_is_persisted_and_allows_immediate_resend(client, monkeypatch):
    email = "delivery-failure@example.com"
    tenant_id = "default"
    _clean(email)
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "testing")
    monkeypatch.setenv("PESAGUARD_ENV", "testing")
    monkeypatch.setattr(advanced_features, "_is_production_environment", lambda: True)
    monkeypatch.setattr(
        advanced_features,
        "send_verification_otp_email",
        lambda **kwargs: MailResult(False, error_code="EMAIL_DELIVERY_FAILED", retryable=True),
    )
    monkeypatch.setattr(
        advanced_features,
        "send_resend_otp_email",
        lambda **kwargs: MailResult(False, error_code="EMAIL_DELIVERY_FAILED", retryable=True),
    )

    response = client.post(
        "/auth/register",
        json={"username": "delivery-failure", "email": email, "password": TEST_PASSWORD, "tenant_id": tenant_id, "terms_accepted": True},
    )
    assert response.status_code == 201
    assert response.get_json()["delivery_status"] == "FAILED"
    assert response.get_json()["cooldown_seconds"] == 0
    assert "verification_token" not in response.get_json()
    _reset_registration_route_limiter()
    resend = client.post("/auth/verify-email/resend", json={"email": email, "tenant_id": tenant_id, "terms_accepted": True})
    assert resend.status_code == 202, resend.get_data(as_text=True)
    assert resend.get_json()["deliveryStatus"] == "FAILED"
    assert resend.get_json()["cooldownSeconds"] == 0
    assert resend.get_json()["errorReason"] == "EMAIL_DELIVERY_FAILED"

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        challenge = session.query(PasswordlessChallenge).filter_by(
            user_id=account.id, tenant_id=tenant_id,
        ).order_by(PasswordlessChallenge.created_at.desc()).first()
        delivery = session.query(EmailNotification).filter_by(
            recipient_email=email, report_type="email_verification",
        ).order_by(EmailNotification.created_at.desc()).first()
        assert challenge.status == "delivery_failed"
        assert delivery.status == "failed"
        assert delivery.error_message == "EMAIL_DELIVERY_FAILED"

    _clean(email)
