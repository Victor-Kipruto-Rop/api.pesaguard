from types import SimpleNamespace
import uuid

import pytest

import app_4_advanced_features as advanced_features
from app_4_advanced_features import SessionLocal, app
from action_audit import ActionAuditEntry
from communications.models import (
    CommunicationNotification,
    CommunicationOtpChallenge,
    CommunicationOutboxEntry,
)
from models import PasswordCredential, PasswordHistory, PasswordResetState, UserAccount, UserIdentity


@pytest.fixture(autouse=True)
def mock_password_reset_email_delivery(monkeypatch):
    for limiter in advanced_features._LOGIN_PROTECTION_LIMITERS.values():
        monkeypatch.setattr(limiter, "fail_closed", False)
    monkeypatch.setattr(
        advanced_features,
        "send_password_reset_otp_email",
        lambda **_kwargs: SimpleNamespace(ok=True, message_id="mock-email", error_code=None),
    )


@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


def _clean(email: str, tenant_id: str = "credential-tenant"):
    with SessionLocal() as session:
        accounts = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).all()
        user_ids = [account.id for account in accounts]
        if user_ids:
            session.query(PasswordResetState).filter(PasswordResetState.user_id.in_(user_ids)).delete(synchronize_session=False)
            session.query(PasswordHistory).filter(PasswordHistory.user_id.in_(user_ids)).delete(synchronize_session=False)
            session.query(PasswordCredential).filter(PasswordCredential.user_id.in_(user_ids)).delete(synchronize_session=False)
        session.query(CommunicationOutboxEntry).filter_by(tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.query(CommunicationNotification).filter_by(tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.query(CommunicationOtpChallenge).filter_by(
            recipient=email,
            tenant_id=tenant_id,
        ).delete(synchronize_session=False)
        session.query(UserIdentity).filter_by(email=email, tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).delete(synchronize_session=False)
        session.commit()


def test_argon2id_credential_rotation_history_and_single_use_reset(client):
    email = f"credential-user-{uuid.uuid4().hex}@example.com"

    registration = client.post(
        "/auth/register",
        json={"username": "credential-user", "email": email, "password": "OriginalPass123!", "terms_accepted": True},
    )
    assert registration.status_code == 201, registration.get_data(as_text=True)
    registration_data = registration.get_json()
    tenant_id = registration_data["user"]["tenant_id"]
    verification_token = registration_data["verification_token"]
    assert client.post(
        "/auth/verify-email",
        json={"email": email, "token": verification_token, "tenant_id": tenant_id},
    ).status_code == 200

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        credential = session.query(PasswordCredential).filter_by(user_id=account.id, status="ACTIVE").one()
        assert credential.algorithm == "argon2id"
        assert credential.password_hash.startswith("$argon2id$")
        assert credential.parameters["memory_cost_kib"] == 65536
        assert credential.parameters["time_cost"] == 3
        assert "OriginalPass123!" not in credential.password_hash
        assert account.password_hash is None
        assert account.password_salt is None

        account.status = "locked"
        session.commit()

    reset_request = client.post("/auth/password-reset/request", json={"email": email, "tenant_id": tenant_id})
    assert reset_request.status_code == 200
    reset_token = reset_request.get_json()["reset_token"]
    with SessionLocal() as session:
        reset_challenge = session.query(CommunicationOtpChallenge).filter_by(
            tenant_id=tenant_id,
            recipient=email,
            purpose="password_reset",
        ).one()
        assert reset_challenge.code_hash != reset_token
        assert 0 < (reset_challenge.expires_at - reset_challenge.created_at).total_seconds() <= 300

    cooldown = client.post("/auth/password-reset/request", json={"email": email, "tenant_id": tenant_id})
    assert cooldown.status_code == 429
    assert cooldown.get_json()["code"] == "COOLDOWN_ACTIVE"

    reset_confirm = client.post(
        "/auth/password-reset/confirm",
        json={"email": email, "token": reset_token, "new_password": "RotatedPass45678!", "tenant_id": tenant_id},
    )
    assert reset_confirm.status_code == 200, reset_confirm.get_data(as_text=True)

    reused = client.post(
        "/auth/password-reset/confirm",
        json={"email": email, "token": reset_token, "new_password": "AnotherPass78901!", "tenant_id": tenant_id},
    )
    assert reused.status_code == 400

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        assert account.status == "active"
        notification = session.query(CommunicationNotification).filter_by(
            tenant_id=tenant_id,
            recipient=email,
            template_id="email.catalog.password_changed",
        ).one()
        outbox = session.query(CommunicationOutboxEntry).filter_by(
            notification_id=notification.id,
            tenant_id=tenant_id,
        ).one()
        active = session.query(PasswordCredential).filter_by(user_id=account.id, status="ACTIVE").one()
        revoked = session.query(PasswordCredential).filter_by(user_id=account.id, status="REVOKED").all()
        history = session.query(PasswordHistory).filter_by(user_id=account.id).all()
        reset_challenge = session.query(CommunicationOtpChallenge).filter_by(
            tenant_id=tenant_id,
            recipient=email,
            purpose="password_reset",
        ).one()
        assert active.algorithm == "argon2id"
        assert revoked
        assert history
        assert reset_challenge.consumed_at is not None
        assert reset_challenge.attempts == 1
        assert notification.status == "queued"
        assert notification.idempotency_key == f"password-changed/{account.id}/{reset_challenge.id}"
        assert notification.metadata_json["catalog_key"] == "password_changed"
        assert notification.metadata_json["event_reference"] == reset_challenge.id
        assert outbox.status == "pending"

    assert client.post(
        "/auth/login",
        json={"username": email, "password": "RotatedPass45678!", "tenant_id": tenant_id},
    ).status_code == 200
    assert client.post(
        "/auth/login",
        json={"username": email, "password": "OriginalPass123!", "tenant_id": tenant_id},
    ).status_code == 401

    _clean(email, tenant_id)


def test_verified_password_reset_clears_compromise_hold_without_restoring_account(client):
    email = f"recovery-{uuid.uuid4().hex}@example.test"
    tenant_id = f"recovery-{uuid.uuid4().hex[:12]}"
    user_id = f"user_{uuid.uuid4().hex}"
    with SessionLocal() as session:
        session.add(UserAccount(
            id=user_id,
            tenant_id=tenant_id,
            username="compromised-account",
            email=email,
            roles=["operator"],
            attributes={
                "email_verified": True,
                "security_recovery_required": True,
            },
            status="suspended",
        ))
        session.commit()

    reset_request = client.post(
        "/auth/password-reset/request",
        json={"email": email, "tenant_id": tenant_id},
    )
    assert reset_request.status_code == 200
    reset_token = reset_request.get_json()["reset_token"]
    reset = client.post(
        "/auth/password-reset/confirm",
        json={
            "email": email,
            "token": reset_token,
            "new_password": "RecoveredPassphrase2026!",
            "tenant_id": tenant_id,
        },
    )
    assert reset.status_code == 200, reset.get_data(as_text=True)

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(
            id=user_id,
            tenant_id=tenant_id,
        ).one()
        assert account.status == "suspended"
        assert account.attributes.get("security_recovery_required") is None
        notification = session.query(CommunicationNotification).filter_by(
            tenant_id=tenant_id,
            recipient=email,
            template_id="email.catalog.password_changed",
        ).one()
        assert notification.status == "queued"
        recovery_audit = session.query(ActionAuditEntry).filter_by(
            tenant_id=tenant_id,
            action="password.reset.security_recovery_completed",
            resource_id=user_id,
        ).one()
        assert recovery_audit.outcome == "success"

    _clean(email, tenant_id)
