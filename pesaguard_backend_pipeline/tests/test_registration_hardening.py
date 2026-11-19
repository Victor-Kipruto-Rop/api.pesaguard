from datetime import datetime, timedelta, timezone

import pytest

import app_4_advanced_features as advanced_features
from test_config import configure_test_database

configure_test_database()

from action_audit import ActionAuditEntry
from app_4_advanced_features import SessionLocal, app
from models import EmailNotification, PasswordlessChallenge, UserAccount, UserIdentity
from communications.mailer import MailResult
from communications.models import CommunicationOtpChallenge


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


def _clean(email: str, tenant_id: str = "registration-tenant"):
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


def test_registration_normalization_duplicate_generic_response_and_audit(client):
    email = "register@example.com"
    tenant_id = "registration-tenant"
    _clean(email)

    first = client.post(
        "/auth/register",
        json={"username": "register-user", "email": "  REGISTER@EXAMPLE.COM ", "password": "StrongPass123!", "tenant_id": tenant_id},
    )
    assert first.status_code == 201, first.get_data(as_text=True)
    token = first.get_json()["verification_token"]

    duplicate_pending = client.post(
        "/auth/register",
        json={"username": "register-user", "email": email, "password": "StrongPass123!", "tenant_id": tenant_id},
    )
    assert duplicate_pending.status_code == 202

    _expire_resend_cooldown(email, tenant_id)
    resend = client.post("/auth/verify-email/resend", json={"email": email, "tenant_id": tenant_id})
    assert resend.status_code == 202
    assert client.post("/auth/verify-email", json={"email": email, "token": resend.get_json()["verification_token"], "tenant_id": tenant_id}).status_code == 200

    duplicate_active = client.post(
        "/auth/register",
        json={"username": "another-name", "email": email, "password": "StrongPass123!", "tenant_id": tenant_id},
    )
    assert duplicate_active.status_code == 202
    assert duplicate_active.get_json() == {"status": "accepted"}

    with SessionLocal() as session:
        identity = session.query(UserIdentity).filter_by(email=email, tenant_id=tenant_id).one()
        assert identity.email == "register@example.com"
        assert session.query(ActionAuditEntry).filter_by(action="registration.created", resource_id=identity.user_id).count() == 1
        assert session.query(ActionAuditEntry).filter_by(action="registration.duplicate", resource_id=identity.user_id).count() == 1

    _clean(email)


def test_honeypot_and_resend_single_use_attempt_limit(client, monkeypatch):
    email = "resend@example.com"
    tenant_id = "registration-tenant"
    _clean(email)

    bot = client.post(
        "/auth/register",
        json={"username": "bot", "email": email, "password": "StrongPass123!", "tenant_id": tenant_id, "website": "https://bot.invalid"},
    )
    assert bot.status_code == 202
    with SessionLocal() as session:
        assert session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).count() == 0

    created = client.post(
        "/auth/register",
        json={"username": "resend-user", "email": email, "password": "StrongPass123!", "tenant_id": tenant_id},
    )
    assert created.status_code == 201
    old_token = created.get_json()["verification_token"]

    cooldown = client.post("/auth/verify-email/resend", json={"email": email, "tenant_id": tenant_id})
    assert cooldown.status_code == 429
    assert cooldown.get_json()["code"] == "COOLDOWN_ACTIVE"

    _expire_resend_cooldown(email, tenant_id)
    resent = client.post("/auth/verify-email/resend", json={"email": email, "tenant_id": tenant_id})
    assert resent.status_code == 202
    new_token = resent.get_json()["verification_token"]
    assert new_token != old_token
    assert client.post("/auth/verify-email", json={"email": email, "token": old_token, "tenant_id": tenant_id}).status_code == 400

    failed_attempts = [
        client.post("/auth/verify-email", json={"email": email, "token": "wrong-token", "tenant_id": tenant_id})
        for _ in range(4)
    ]
    assert [response.status_code for response in failed_attempts] == [400, 400, 400, 423]
    assert client.post("/auth/verify-email", json={"email": email, "token": new_token, "tenant_id": tenant_id}).status_code == 423

    _clean(email)


def test_verification_delivery_failure_is_persisted_and_allows_immediate_resend(client, monkeypatch):
    email = "delivery-failure@example.com"
    tenant_id = "registration-tenant"
    _clean(email)
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "testing")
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
        json={"username": "delivery-failure", "email": email, "password": "StrongPass123!", "tenant_id": tenant_id},
    )
    assert response.status_code == 201
    assert response.get_json()["delivery_status"] == "FAILED"
    assert response.get_json()["cooldown_seconds"] == 0
    assert "verification_token" not in response.get_json()
    resend = client.post("/auth/verify-email/resend", json={"email": email, "tenant_id": tenant_id})
    assert resend.status_code == 202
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
