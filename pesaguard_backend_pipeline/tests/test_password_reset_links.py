import base64
import secrets
import hashlib
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

import app_4_advanced_features as advanced_features
import pytest
from action_audit import ActionAuditEntry
from app_4_advanced_features import SessionLocal, app
from communications import mailer
from communications.models import CommunicationNotification, CommunicationOutboxEntry
from models import EmailNotification, PasswordCredential, PasswordResetState, UserAccount, UserSession


@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


def _accepted_email(**_kwargs):
    return SimpleNamespace(ok=True, message_id="mock-reset-email", error_code=None)


def _register_verified_user(client, monkeypatch):
    monkeypatch.setattr(advanced_features, "send_verification_otp_email", _accepted_email)
    monkeypatch.setattr(advanced_features, "send_welcome_onboarding_email", _accepted_email)
    email = f"password-reset-{uuid.uuid4().hex}@example.com"
    response = client.post(
        "/auth/register",
        json={
            "username": email,
            "email": email,
            "password": "Cedar-River-135!Orchid",
            "terms_accepted": True,
        },
    )
    assert response.status_code == 201, response.get_data(as_text=True)
    registration = response.get_json()
    tenant_id = registration["user"]["tenant_id"]
    verified = client.post(
        "/auth/verify-email",
        json={
            "email": email,
            "token": registration["verification_token"],
            "tenant_id": tenant_id,
        },
    )
    assert verified.status_code == 200, verified.get_data(as_text=True)
    return email, tenant_id


def _reset_token(reset_url):
    return parse_qs(urlparse(reset_url).query)["token"][0]


def test_forgot_password_is_generic_normalizes_email_and_throttles_per_email(client, monkeypatch):
    monkeypatch.setenv("PESAGUARD_APP_URL", "https://app.pesaguard.co.ke")
    email, _tenant_id = _register_verified_user(client, monkeypatch)
    delivered = []
    monkeypatch.setattr(
        advanced_features,
        "send_password_reset_email",
        lambda **kwargs: delivered.append(kwargs) or _accepted_email(),
    )
    clock = [datetime.now(UTC)]
    monkeypatch.setattr(advanced_features, "_now_utc", lambda: clock[0])

    existing = client.post("/auth/forgot-password", json={"email": f"  {email.upper()}  "})
    unknown = client.post("/auth/forgot-password", json={"email": "not-registered@example.com"})

    assert existing.status_code == unknown.status_code == 202
    assert existing.get_json() == unknown.get_json() == {"status": "accepted"}
    assert len(delivered) == 1
    assert delivered[0]["to"] == email
    reset_url = delivered[0]["reset_url"]
    parsed_reset_url = urlparse(reset_url)
    assert f"{parsed_reset_url.scheme}://{parsed_reset_url.netloc}" == "https://app.pesaguard.co.ke"
    assert parsed_reset_url.path == "/reset-password"
    assert set(parse_qs(parsed_reset_url.query)) == {"token"}
    assert _reset_token(reset_url)

    immediate_retry = client.post("/auth/forgot-password", json={"email": email})
    assert immediate_retry.status_code == 202
    assert immediate_retry.get_json() == {"status": "accepted"}
    assert len(delivered) == 1

    clock[0] += timedelta(seconds=61)
    allowed_retry = client.post("/auth/forgot-password", json={"email": email})
    assert allowed_retry.status_code == 202
    assert len(delivered) == 2
    revoked_link = client.post(
        "/auth/reset-password",
        json={
            "token": _reset_token(delivered[0]["reset_url"]),
            "new_password": "Jade-Harbor-820!Mango",
        },
    )
    assert revoked_link.status_code == 400
    assert revoked_link.get_json()["error"] == "invalid_reset_token"
    with SessionLocal() as session:
        reset_states = session.query(PasswordResetState).filter_by(user_id=delivered[0]["user_id"]).all()
        assert sorted(state.status for state in reset_states) == ["PENDING", "REVOKED"]


def test_forgot_password_stays_generic_when_email_delivery_fails(client, monkeypatch):
    email, tenant_id = _register_verified_user(client, monkeypatch)
    monkeypatch.setattr(
        advanced_features,
        "send_password_reset_email",
        lambda **_kwargs: SimpleNamespace(
            ok=False,
            error_code="EMAIL_DELIVERY_FAILED",
        ),
    )
    correlation_id = "recovery-provider-failure-01"

    response = client.post(
        "/auth/forgot-password",
        json={"email": email},
        headers={"X-Correlation-ID": correlation_id},
    )

    assert response.status_code == 202
    assert response.get_json() == {"status": "accepted"}
    with SessionLocal() as session:
        notification = session.query(EmailNotification).filter_by(
            tenant_id=tenant_id,
            recipient_email=email,
            report_type="password_reset",
        ).one()
        assert notification.delivery_status == "failed"
        assert notification.provider_message_id is None
        assert notification.correlation_id == correlation_id


def test_reset_email_provider_acceptance_and_resend_delivery_are_tracked(client, monkeypatch):
    email, tenant_id = _register_verified_user(client, monkeypatch)
    monkeypatch.setattr(
        advanced_features,
        "send_password_reset_email",
        lambda **_kwargs: SimpleNamespace(
            ok=True,
            message_id="re_password_reset_delivery",
            provider="resend",
            error_code=None,
        ),
    )
    correlation_id = "recovery-correlation-01"

    response = client.post(
        "/auth/forgot-password",
        json={"email": email},
        headers={"X-Correlation-ID": correlation_id},
    )

    assert response.status_code == 202
    with SessionLocal() as session:
        notification = session.query(EmailNotification).filter_by(
            tenant_id=tenant_id,
            recipient_email=email,
            report_type="password_reset",
        ).one()
        assert notification.provider == "resend"
        assert notification.provider_message_id == "re_password_reset_delivery"
        assert notification.delivery_status == "accepted"
        assert notification.correlation_id == correlation_id

        from communications.webhooks import process_resend_delivery_event

        payload = {
            "type": "email.delivered",
            "created_at": "2025-01-01T00:00:00Z",
            "data": {"email_id": "re_password_reset_delivery"},
        }
        delivered = process_resend_delivery_event(
            session,
            provider_event_id="recovery-delivery-event-01",
            event_type="email.delivered",
            payload=payload,
            raw_body=b'{"type":"email.delivered","created_at":"2025-01-01T00:00:00Z","data":{"email_id":"re_password_reset_delivery"}}',
        )
        assert delivered["status"] == "processed"
        assert delivered["delivery_status"] == "delivered"
        from communications.models import CommunicationWebhookEvent

        webhook_event = session.query(CommunicationWebhookEvent).filter_by(
            provider="resend",
            provider_event_id="recovery-delivery-event-01",
            event_type="email.delivered",
        ).one()
        assert webhook_event.payload == payload
        late_sent = process_resend_delivery_event(
            session,
            provider_event_id="recovery-delivery-event-02",
            event_type="email.sent",
            payload={
                "type": "email.sent",
                "data": {"email_id": "re_password_reset_delivery"},
            },
            raw_body=b'{"type":"email.sent","data":{"email_id":"re_password_reset_delivery"}}',
        )
        assert late_sent["delivery_status"] == "delivered"
        duplicate = process_resend_delivery_event(
            session,
            provider_event_id="recovery-delivery-event-01",
            event_type="email.delivered",
            payload=payload,
            raw_body=b'{"type":"email.delivered","created_at":"2025-01-01T00:00:00Z","data":{"email_id":"re_password_reset_delivery"}}',
        )
        assert duplicate["status"] == "duplicate"
        session.commit()

    with SessionLocal() as session:
        notification = session.query(EmailNotification).filter_by(
            tenant_id=tenant_id,
            recipient_email=email,
            report_type="password_reset",
        ).one()
        assert notification.delivery_status == "delivered"
        assert notification.delivered_at is not None


def test_forgot_password_applies_ip_rate_limit(client, monkeypatch):
    monkeypatch.setattr(advanced_features, "send_password_reset_email", _accepted_email)
    responses = [
        client.post(
            "/auth/forgot-password",
            json={"email": f"ip-limit-{index}@example.com"},
        )
        for index in range(11)
    ]

    assert all(response.status_code == 202 for response in responses[:10])
    assert responses[10].status_code == 429
    assert responses[10].get_json()["error"] == "rate_limit_exceeded"


def test_password_reset_email_limit_caps_requests_at_five_per_hour():
    email = f"hourly-limit-{uuid.uuid4().hex}@example.com"
    start = datetime.now(UTC)
    with SessionLocal() as session:
        for attempt in range(5):
            assert advanced_features._password_reset_request_allowed(
                session,
                email,
                start + timedelta(seconds=61 * attempt),
            )
        assert not advanced_features._password_reset_request_allowed(
            session,
            email,
            start + timedelta(seconds=61 * 5),
        )
        session.commit()


def test_reset_request_is_available_through_api_auth_mount(monkeypatch):
    from fastapi.testclient import TestClient

    from pesaguard_backend_pipeline.fastapi_app import app as control_plane

    monkeypatch.setattr(advanced_features, "send_password_reset_email", _accepted_email)
    with TestClient(control_plane) as api_client:
        response = api_client.post(
            "/api/auth/forgot-password",
            json={"email": f"fastapi-reset-{uuid.uuid4().hex}@example.com"},
        )

    assert response.status_code == 202
    assert response.json() == {"status": "accepted"}


def test_reset_link_is_hashed_short_lived_single_use_and_revokes_sessions(client, monkeypatch):
    email, tenant_id = _register_verified_user(client, monkeypatch)
    delivered = []
    monkeypatch.setattr(
        advanced_features,
        "send_password_reset_email",
        lambda **kwargs: delivered.append(kwargs) or _accepted_email(),
    )

    login = client.post(
        "/auth/login",
        json={
            "username": email,
            "password": "Cedar-River-135!Orchid",
            "tenant_id": tenant_id,
            "device_id": "reset-flow-device",
        },
    )
    assert login.status_code == 200, login.get_data(as_text=True)
    old_access_token = login.get_json()["access_token"]
    request = client.post("/auth/forgot-password", json={"email": email})
    assert request.status_code == 202
    token = _reset_token(delivered[0]["reset_url"])
    now = datetime.now(UTC)

    with SessionLocal() as session:
        reset_state = session.query(PasswordResetState).filter_by(
            reset_id=delivered[0]["reset_id"],
        ).one()
        assert reset_state.token_hash == hashlib.sha256(token.encode("utf-8")).hexdigest()
        assert token not in reset_state.token_hash
        assert (reset_state.expires_at.replace(tzinfo=UTC) - reset_state.requested_at.replace(tzinfo=UTC)) == timedelta(minutes=15)
        assert reset_state.requested_at.replace(tzinfo=UTC) <= now + timedelta(seconds=1)
        user_session = session.query(UserSession).filter_by(
            user_id=delivered[0]["user_id"],
            device_id="reset-flow-device",
        ).one()
        assert user_session.active is True

    reset = client.post(
        "/auth/reset-password",
        json={"token": token, "new_password": "Jade-Harbor-820!Mango"},
    )
    assert reset.status_code == 200, reset.get_data(as_text=True)
    replay = client.post(
        "/auth/reset-password",
        json={"token": token, "new_password": "Jade-Harbor-820!Mango"},
    )
    assert replay.status_code == 400
    assert replay.get_json()["error"] == "invalid_reset_token"
    assert client.get(
        "/auth/verify",
        headers={"Authorization": f"Bearer {old_access_token}"},
    ).status_code == 401

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        notification = session.query(CommunicationNotification).filter_by(
            tenant_id=tenant_id,
            recipient=email,
            template_id="email.catalog.password_changed",
        ).one()
        outbox = session.query(CommunicationOutboxEntry).filter_by(
            notification_id=notification.id,
            tenant_id=tenant_id,
        ).one()
        credential = session.query(PasswordCredential).filter_by(
            user_id=account.id,
            tenant_id=tenant_id,
            status="ACTIVE",
        ).one()
        reset_state = session.query(PasswordResetState).filter_by(
            reset_id=delivered[0]["reset_id"],
        ).one()
        user_session = session.query(UserSession).filter_by(
            user_id=account.id,
            device_id="reset-flow-device",
        ).one()
        audit = session.query(ActionAuditEntry).filter_by(
            tenant_id=tenant_id,
            action="PASSWORD_RESET_COMPLETED",
            resource_id=account.id,
        ).one()
        assert credential.password_hash.startswith("$argon2id$")
        assert advanced_features._argon2_verify_password(
            credential.password_hash,
            "Jade-Harbor-820!Mango",
        )
        assert account.attributes["password_updated_at"]
        assert reset_state.status == "USED"
        assert reset_state.consumed_at is not None
        assert user_session.active is False
        assert user_session.revoked_at is not None
        assert audit.details["method"] == "email_reset_link"
        assert notification.status == "queued"
        assert notification.metadata_json["catalog_key"] == "password_changed"
        assert outbox.status == "pending"
        session.query(CommunicationOutboxEntry).filter_by(tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.query(CommunicationNotification).filter_by(tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.commit()


def test_reset_link_cannot_restore_an_account_suspended_after_issue(client, monkeypatch):
    email, tenant_id = _register_verified_user(client, monkeypatch)
    delivered = []
    monkeypatch.setattr(
        advanced_features,
        "send_password_reset_email",
        lambda **kwargs: delivered.append(kwargs) or _accepted_email(),
    )
    assert client.post("/auth/forgot-password", json={"email": email}).status_code == 202
    token = _reset_token(delivered[0]["reset_url"])

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        account.status = "suspended"
        advanced_features._upsert_user_identity(session, account)
        session.commit()

    response = client.post(
        "/auth/reset-password",
        json={"token": token, "new_password": "Jade-Harbor-820!Mango"},
    )

    assert response.status_code == 400
    assert response.get_json()["error"] == "invalid_reset_token"
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        credential = session.query(PasswordCredential).filter_by(
            user_id=account.id,
            tenant_id=tenant_id,
            status="ACTIVE",
        ).one()
        reset_state = session.query(PasswordResetState).filter_by(
            reset_id=delivered[0]["reset_id"],
        ).one()
        assert account.status == "suspended"
        assert advanced_features._argon2_verify_password(credential.password_hash, "Cedar-River-135!Orchid")
        assert reset_state.status == "REVOKED"


def test_forgot_password_does_not_issue_links_for_disabled_accounts(client, monkeypatch):
    email, tenant_id = _register_verified_user(client, monkeypatch)
    delivered = []
    monkeypatch.setattr(
        advanced_features,
        "send_password_reset_email",
        lambda **kwargs: delivered.append(kwargs) or _accepted_email(),
    )
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        account_id = account.id
        account.status = "disabled"
        advanced_features._upsert_user_identity(session, account)
        session.commit()

    response = client.post("/auth/forgot-password", json={"email": email})

    assert response.status_code == 202
    assert response.get_json() == {"status": "accepted"}
    assert delivered == []
    with SessionLocal() as session:
        assert session.query(PasswordResetState).filter_by(
            user_id=account_id,
            tenant_id=tenant_id,
        ).count() == 0


def test_step_up_does_not_issue_challenges_for_disabled_accounts(client, monkeypatch):
    email, tenant_id = _register_verified_user(client, monkeypatch)
    delivered = []
    monkeypatch.setattr(
        advanced_features,
        "_deliver_session_step_up",
        lambda *args, **kwargs: delivered.append(args) or True,
    )
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        account.status = "disabled"
        advanced_features._upsert_user_identity(session, account)
        session.commit()

    step_up = client.post(
        "/auth/session-step-up",
        json={"identifier": email, "tenant_id": tenant_id},
    )
    resend = client.post(
        "/auth/session-step-up/resend",
        json={"identifier": email, "tenant_id": tenant_id},
    )

    assert step_up.status_code == resend.status_code == 202
    assert delivered == []


def test_expired_reset_link_is_rejected(client, monkeypatch):
    email, _tenant_id = _register_verified_user(client, monkeypatch)
    delivered = []
    monkeypatch.setattr(
        advanced_features,
        "send_password_reset_email",
        lambda **kwargs: delivered.append(kwargs) or _accepted_email(),
    )
    clock = [datetime.now(UTC)]
    monkeypatch.setattr(advanced_features, "_now_utc", lambda: clock[0])

    assert client.post("/auth/forgot-password", json={"email": email}).status_code == 202
    reset_id = delivered[0]["reset_id"]
    clock[0] += timedelta(minutes=16)
    response = client.post(
        "/auth/reset-password",
        json={"token": _reset_token(delivered[0]["reset_url"]), "new_password": "Jade-Harbor-820!Mango"},
    )

    assert response.status_code == 400
    assert response.get_json()["error"] == "invalid_reset_token"
    with SessionLocal() as session:
        reset_state = session.query(PasswordResetState).filter_by(reset_id=reset_id).one()
        assert reset_state.status == "EXPIRED"


def test_reset_email_payload_uses_security_sender_and_sequential_resend_smtp_fallback(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    monkeypatch.setenv("RESEND_API_KEY", "test-resend-key")
    monkeypatch.delenv("PESAGUARD_EMAIL_DIAGNOSTIC_PROVIDER", raising=False)
    monkeypatch.setenv("SMTP_HOST", "smtp.gmail.com")
    monkeypatch.setenv("SMTP_PORT", "587")
    request_calls = []
    smtp_calls = []

    def resend_success(request):
        request_calls.append(("resend", request))
        return SimpleNamespace(provider_message_id="resend-message")

    monkeypatch.setattr(
        mailer,
        "build_resend_email_provider",
        lambda **_kwargs: SimpleNamespace(send=resend_success),
    )
    monkeypatch.setattr(
        mailer,
        "build_smtp_email_provider",
        lambda: SimpleNamespace(
            send=lambda request: smtp_calls.append(request)
            or SimpleNamespace(provider_message_id="smtp-message"),
        ),
    )
    accepted = mailer.send_password_reset_email(
        to="person@example.com",
        reset_url="https://app.pesaguard.co.ke/reset-password?token=sample-secret-token-0123456789-abcdefgh",
        user_id="user-1",
        reset_id="reset-1",
    )

    assert accepted.ok is True
    assert accepted.provider == "resend"
    assert smtp_calls == []
    email_request = request_calls[0][1]
    payload = email_request.variables
    assert payload["from_email"] == "PesaGuard Security <security@pesaguard.co.ke>"
    assert payload["reply_to"] == "support@pesaguard.co.ke"
    assert payload["subject"] == "Reset your PesaGuard password"
    assert "Reset your password" in email_request.message
    assert "15 minutes" in email_request.message
    assert "ignore this email" in email_request.message
    assert "Reset your password" in payload["html"]
    assert 'data-pesaguard-email-cta="1"' in payload["html"]
    assert 'background-color:#0B0F14' not in payload["html"]
    assert 'background-color:#121212' not in payload["html"]
    assert 'href="https://app.pesaguard.co.ke/reset-password?token=sample-secret-token-0123456789-abcdefgh"' in payload["html"]
    assert "can only be used once" in payload["html"]

    order = []

    def resend_failure(request):
        order.append(("resend", request))
        raise RuntimeError("provider unavailable")

    def smtp_success(request):
        order.append(("smtp", request))
        return SimpleNamespace(provider_message_id="smtp-fallback-message")

    monkeypatch.setattr(
        mailer,
        "build_resend_email_provider",
        lambda **_kwargs: SimpleNamespace(send=resend_failure),
    )
    monkeypatch.setattr(
        mailer,
        "build_smtp_email_provider",
        lambda: SimpleNamespace(send=smtp_success),
    )
    fallback = mailer.send_password_reset_email(
        to="person@example.com",
        reset_url="https://app.pesaguard.co.ke/reset-password?token=sample-secret-token-0123456789-abcdefgh",
        user_id="user-1",
        reset_id="reset-2",
    )

    assert fallback.ok is True
    assert fallback.provider == "smtp"
    assert fallback.fallback_used is True
    assert [provider for provider, _request in order] == ["resend", "smtp"]
    assert order[0][1] is order[1][1]
    assert order[0][1].idempotency_key == "password-reset-link/user-1/reset-2"


def test_platform_admin_email_uses_admin_portal_and_keeps_mfa(client, monkeypatch):
    from models import MFAFactor

    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    monkeypatch.setenv("PESAGUARD_ADMIN_APP_URL", "https://admin.pesaguard.co.ke")
    monkeypatch.setenv("PESAGUARD_AUDIT_SIGNING_KEY", base64.b64encode(secrets.token_bytes(32)).decode())
    monkeypatch.setenv("PESAGUARD_PAYLOAD_ENCRYPTION_KEY", "synthetic-payload-key-for-reset-tests-only")
    emitted = []
    monkeypatch.setattr(mailer, "_send", lambda **data: emitted.append(data) or _accepted_email())

    email = f"admin-reset-{uuid.uuid4().hex}@example.test"
    tenant = "first-platform-operator"
    user_id = f"admin-reset-{uuid.uuid4().hex}"
    with SessionLocal.begin() as session:
        account = UserAccount(
            id=user_id, tenant_id=tenant, username="Platform Operator", email=email,
            roles=["super-admin"], status="active", mfa_enabled=True,
            attributes={"email_verified": True, "onboarding_completed": True},
        )
        session.add(account)
        session.flush()
        advanced_features._store_password_credential_hash(
            session, account, advanced_features._argon2_hash_password("Synthetic old password 76!"),
            "test setup",
        )
        session.add(MFAFactor(
            tenant_id=tenant, user_id=user_id, factor_type="totp", factor_kind="totp",
            status="active", secret_encrypted=advanced_features.encrypt_value("JBSWY3DPEHPK3PXP"),
            confirmed_at=datetime.now(UTC),
        ))

    sent = client.post(
        "/auth/forgot-password",
        json={"email": email, "redirect_url": "https://example.test/collect"},
        headers={"Origin": "https://admin.pesaguard.co.ke"},
    )
    assert sent.status_code == 202 and sent.json == {"status": "accepted"}
    notice, = emitted
    assert notice["subject"] == "Reset your PesaGuard Admin password"
    assert notice["purpose"] == "admin_password_reset_link"
    assert "Reset your Admin password" in notice["markup"]
    assert "enrolled authenticator or a recovery code" in notice["text"]
    prefix = "Reset your Admin password: "
    reset_url = next(line[len(prefix):] for line in notice["text"].splitlines() if line.startswith(prefix))
    assert reset_url.startswith("https://admin.pesaguard.co.ke/reset-password?token=")
    assert reset_url in notice["markup"]
    assert "https://example.test/collect" not in notice["markup"]

    body = {"token": _reset_token(reset_url), "new_password": "Synthetic updated password 192!"}
    done = client.post("/auth/reset-password", json=body, headers={"Origin": "https://admin.pesaguard.co.ke"})
    assert done.status_code == 200 and done.json["status"] == "success"
    assert not ({"token", "session_id", "access_token"} & done.json.keys())
    assert client.post("/auth/reset-password", json=body).status_code == 400
    with SessionLocal() as session:
        account = session.get(UserAccount, user_id)
        assert account.mfa_enabled is True and account.roles == ["super-admin"]
        notification = session.query(CommunicationNotification).filter_by(
            tenant_id=tenant, recipient=email, template_id="email.catalog.password_changed",
        ).one()
        assert notification.status == "queued"
        assert "https://admin.pesaguard.co.ke/forgot-password" in notification.message
        factor = session.query(MFAFactor).filter_by(user_id=user_id).one()
        assert factor.status == "active"
        assert advanced_features.decrypt_value(factor.secret_encrypted) == "JBSWY3DPEHPK3PXP"
        active = session.query(PasswordCredential).filter_by(user_id=user_id, status="ACTIVE").one()
        assert advanced_features._argon2_verify_password(active.password_hash, body["new_password"])

    from pesaguard.modules.platform_admin.api import require_platform_admin

    monkeypatch.setattr(advanced_features, "ENABLE_REDIS_RATE_LIMITING", True)
    monkeypatch.setattr(advanced_features, "_send_login_detected_alert", lambda *_a, **_kw: None)
    login = {"email": email, "password": body["new_password"]}
    assert client.post("/auth/login", json=login).status_code == 401
    logged_in = client.post("/auth/login", json={
        **login, "totp_code": advanced_features._totp_code("JBSWY3DPEHPK3PXP"),
    })
    assert logged_in.status_code == 200, logged_in.json
    principal = require_platform_admin(authorization="Bearer " + logged_in.json["access_token"])
    assert principal.user_id == user_id


def test_admin_template_refuses_tenant_or_off_domain_link_and_supports_staging(monkeypatch):
    from communications.urls import admin_password_reset_url

    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "staging")
    monkeypatch.setenv("PESAGUARD_ADMIN_APP_URL", "https://staging-admin.pesaguard.co.ke")
    token = "s" * 43
    target = admin_password_reset_url(token)
    assert target == "https://staging-admin.pesaguard.co.ke/reset-password?token=" + token
    for href in ("https://app.pesaguard.co.ke", "https://example.test", "https://admin.pesaguard.co.ke"):
        with pytest.raises(ValueError):
            mailer.send_password_reset_email(
                to="operator@example.test", reset_url=href + "/reset-password?token=" + token,
                user_id="operator", reset_id="synthetic", admin=True,
            )
    monkeypatch.setenv("PESAGUARD_ADMIN_APP_URL", "https://example.test")
    with pytest.raises(ValueError):
        admin_password_reset_url(token)
