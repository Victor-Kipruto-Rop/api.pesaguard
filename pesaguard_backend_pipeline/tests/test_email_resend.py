"""Compatibility-facade tests proving that transactional mail uses the shared provider."""

import email_service as email_module
import pytest


def _stub_mailer_provider(monkeypatch, mailer, deliver):
    class Provider:
        name = "smtp"

        def send(self, request):
            return deliver(request)

    monkeypatch.setattr(mailer, "build_default_provider_for_channel", lambda _channel: Provider())


def test_email_service_uses_shared_transport_and_deterministic_idempotency(monkeypatch):
    captured = []

    def deliver(**kwargs):
        captured.append(kwargs)
        return type("MailResult", (), {"ok": True, "error_code": None})()

    monkeypatch.setattr(email_module, "send_transactional_email", deliver)
    service = email_module.EmailService()
    assert service.send_email(
        "recipient@example.test",
        "Account update",
        "<p>Your workspace is ready.</p>",
        "Your workspace is ready.",
    ) == (True, None)

    request = captured[0]
    assert request["to"] == "recipient@example.test"
    assert request["subject"] == "Account update"
    assert request["text"] == "Your workspace is ready."
    assert "Your workspace is ready." in request["markup"]
    assert request["template_type"] == "application_email"
    assert request["idempotency_key"].startswith("application-email-")
    assert "from_email" not in request
    assert "reply_to" not in request


def test_otp_mailer_uses_window_scoped_idempotency_and_never_logs_code(monkeypatch, caplog):
    from communications import mailer

    captured = []
    monkeypatch.setenv("RESEND_OTP_FROM_EMAIL", "PesaGuard Verification <otp@pesaguard.co.ke>")

    def deliver(request):
        captured.append(request)
        return type("ProviderResult", (), {"provider_message_id": "mail-1"})()

    _stub_mailer_provider(monkeypatch, mailer, deliver)
    result = mailer.send_verification_otp_email(
        to="alex@example.test",
        code="483921",
        expires_in_minutes=5,
        user_id="user-7",
        otp_window_id="window-1",
    )
    assert result.ok is True
    assert result.message_id == "mail-1"
    assert captured[0].idempotency_key == "otp-email-verify-user-7-window-1"
    assert captured[0].variables["reply_to"] == "support@pesaguard.co.ke"
    assert captured[0].variables["from_email"] == "PesaGuard Verification <otp@pesaguard.co.ke>"
    assert "483921" not in caplog.text


def test_welcome_and_new_login_mailers_use_deterministic_keys_and_context(monkeypatch):
    from communications import mailer

    captured = []
    monkeypatch.setenv("RESEND_WELCOME_FROM_EMAIL", "PesaGuard <welcome@pesaguard.co.ke>")
    monkeypatch.setenv("RESEND_SECURITY_FROM_EMAIL", "PesaGuard Security <security@pesaguard.co.ke>")

    def deliver(request):
        captured.append(request)
        return type("ProviderResult", (), {"provider_message_id": "mail-2"})()

    _stub_mailer_provider(monkeypatch, mailer, deliver)
    welcome = mailer.send_welcome_onboarding_email(
        to="alex@example.test",
        full_name="Alex Example",
        dashboard_url="https://app.pesaguard.co.ke/onboarding",
        user_id="user-7",
    )
    login = mailer.send_new_login_detected_email(
        to="alex@example.test",
        user_id="user-7",
        login_event_id="session-9",
        ip_address="203.0.113.9",
        country="KE",
        device="Chrome on Windows",
    )

    assert welcome.ok is True
    assert captured[0].idempotency_key == "welcome-email/user-7"
    assert "Alex Example" in captured[0].message
    assert login.ok is True
    assert captured[1].idempotency_key == "login-alert/user-7/session-9"
    assert captured[0].variables["from_email"] == "PesaGuard <welcome@pesaguard.co.ke>"
    assert captured[1].variables["from_email"] == "PesaGuard Security <security@pesaguard.co.ke>"
    assert all(value in captured[1].message for value in ("203.0.113.9", "KE", "Chrome on Windows"))


def test_sender_accounts_are_configurable_by_event(monkeypatch):
    from communications import mailer

    requests = []

    def deliver(request):
        requests.append(request)
        return type("ProviderResult", (), {"provider_message_id": "mail-3"})()

    _stub_mailer_provider(monkeypatch, mailer, deliver)
    monkeypatch.setenv("RESEND_OTP_FROM_EMAIL", "PesaGuard Verification <otp@pesaguard.co.ke>")
    monkeypatch.setenv("RESEND_WELCOME_FROM_EMAIL", "PesaGuard Welcome <welcome@pesaguard.co.ke>")
    monkeypatch.setenv("RESEND_SECURITY_FROM_EMAIL", "PesaGuard Security <security@pesaguard.co.ke>")
    monkeypatch.setenv("RESEND_SUPPORT_FROM_EMAIL", "PesaGuard Support <support@pesaguard.co.ke>")

    mailer.send_password_reset_otp_email(
        to="alex@example.test", code="725103", expires_in_minutes=5,
        user_id="user-7", otp_window_id="window-2",
    )
    mailer.send_welcome_onboarding_email(
        to="alex@example.test", full_name="Alex", dashboard_url="https://app.pesaguard.co.ke/onboarding",
        user_id="user-7",
    )
    mailer.send_account_notice_email(
        to="alex@example.test", subject="Account update", text="Your account changed.",
        template_type="account_notice", idempotency_key="account-notice/user-7/event-3",
    )

    assert [request.variables["from_email"] for request in requests] == [
        "PesaGuard Verification <otp@pesaguard.co.ke>",
        "PesaGuard Welcome <welcome@pesaguard.co.ke>",
        "PesaGuard Support <support@pesaguard.co.ke>",
    ]


def test_all_event_families_use_their_dedicated_sender(monkeypatch):
    from communications import mailer

    senders = {
        "otp": "PesaGuard Verification <otp@pesaguard.co.ke>",
        "welcome": "PesaGuard <welcome@pesaguard.co.ke>",
        "security": "PesaGuard Security <security@pesaguard.co.ke>",
        "onboarding": "PesaGuard Compliance <onboarding@pesaguard.co.ke>",
        "alerts": "PesaGuard Alerts <alerts@pesaguard.co.ke>",
        "billing": "PesaGuard Billing <billing@pesaguard.co.ke>",
    }
    for sender_type, sender in senders.items():
        monkeypatch.setenv(mailer.DEFAULT_SENDERS[sender_type][0], sender)

    captured = []

    def deliver(request):
        captured.append(request)
        return type("ProviderResult", (), {"provider_message_id": "mail-event-test"})()

    _stub_mailer_provider(monkeypatch, mailer, deliver)
    expected = (
        (mailer.EmailEvent.EMAIL_VERIFY, senders["otp"]),
        (mailer.EmailEvent.FIRST_TIME_EMAIL_VERIFIED, senders["welcome"]),
        (mailer.EmailEvent.NEW_LOGIN_DETECTED, senders["security"]),
        (mailer.EmailEvent.ORG_VERIFICATION_STATUS, senders["onboarding"]),
        (mailer.EmailEvent.WEBHOOK_FAILURE, senders["alerts"]),
        (mailer.EmailEvent.BILLING_EVENT, senders["billing"]),
    )
    for event, _sender in expected:
        result = mailer.send_event_email(
            event=event,
            to="recipient@example.test",
            subject="Event sender test",
            text=f"Event: {event.value}",
            idempotency_key=f"event-test/{event.value}",
        )
        assert result.ok

    assert [request.variables["from_email"] for request in captured] == [
        sender for _event, sender in expected
    ]


def test_resend_provider_sends_configured_sender_and_idempotency(monkeypatch):
    from communications.core.enums import CommunicationChannel
    from communications.core.interfaces import NotificationRequest
    from communications.providers.resend import ResendEmailProvider

    monkeypatch.setenv("RESEND_API_KEY", "re_test_provider_key_123")
    captured = {}

    class Response:
        status_code = 200

        @staticmethod
        def json():
            return {"id": "resend-message-9"}

    def post(url, **kwargs):
        captured["url"] = url
        captured.update(kwargs)
        return Response()

    monkeypatch.setattr("communications.providers.resend.requests.post", post)
    result = ResendEmailProvider().send(
        NotificationRequest(
            tenant_id="test",
            recipient="recipient@example.test",
            message="Verification message",
            channel=CommunicationChannel.EMAIL,
            idempotency_key="verify/user-1/window-1",
            variables={
                "from_email": "PesaGuard Verification <otp@pesaguard.co.ke>",
                "reply_to": "support@pesaguard.co.ke",
                "subject": "Verify your account",
                "html": "<p>Verification message</p>",
                "purpose": "EMAIL_VERIFY",
            },
        )
    )

    assert result.provider == "resend"
    assert result.provider_message_id == "resend-message-9"
    assert captured["url"] == "https://api.resend.com/emails"
    assert captured["headers"]["Idempotency-Key"] == "verify/user-1/window-1"
    assert captured["json"] == {
        "from": "PesaGuard Verification <otp@pesaguard.co.ke>",
        "to": ["recipient@example.test"],
        "subject": "Verify your account",
        "text": "Verification message",
        "html": "<p>Verification message</p>",
        "reply_to": "support@pesaguard.co.ke",
    }


def test_resend_provider_logs_provider_error_without_otp_or_recipient(monkeypatch, caplog):
    from communications.core.enums import CommunicationChannel
    from communications.core.exceptions import PermanentCommunicationError
    from communications.core.interfaces import NotificationRequest
    from communications.providers.resend import ResendEmailProvider

    monkeypatch.setenv("RESEND_API_KEY", "re_test_provider_key_123")

    class Response:
        status_code = 403

        @staticmethod
        def json():
            return {
                "name": "validation_error",
                "statusCode": 403,
                "message": "Code 483921 could not be sent to alex@example.test.",
            }

    monkeypatch.setattr(
        "communications.providers.resend.requests.post",
        lambda *_args, **_kwargs: Response(),
    )
    request = NotificationRequest(
        tenant_id="test",
        recipient="alex@example.test",
        message="Code 483921",
        channel=CommunicationChannel.EMAIL,
        idempotency_key="verify/user-1/window-1",
        variables={"from_email": "otp@pesaguard.co.ke", "purpose": "EMAIL_VERIFY"},
    )

    with caplog.at_level("ERROR"), pytest.raises(PermanentCommunicationError):
        ResendEmailProvider().send(request)

    assert "validation_error" in caplog.text
    assert "403" in caplog.text
    assert "483921" not in caplog.text
    assert "alex@example.test" not in caplog.text
