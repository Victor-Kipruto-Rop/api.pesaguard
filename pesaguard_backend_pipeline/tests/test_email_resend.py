"""Compatibility-facade tests proving that transactional mail uses the shared provider."""

import email_service as email_module
import pytest
from datetime import UTC, datetime


@pytest.fixture(autouse=True)
def reset_email_diagnostic_mode(monkeypatch):
    monkeypatch.delenv("PESAGUARD_EMAIL_DIAGNOSTIC_PROVIDER", raising=False)


def _stub_mailer_provider(monkeypatch, mailer, deliver):
    class Provider:
        name = "smtp"

        def send(self, request):
            return deliver(request)

    monkeypatch.setattr(mailer, "build_resend_email_provider", lambda **_kwargs: Provider())
    monkeypatch.setattr(mailer, "build_smtp_email_provider", lambda: Provider())


def test_email_service_uses_shared_transport_and_deterministic_idempotency(monkeypatch):
    captured = []
    monkeypatch.delenv("RESEND_FROM_EMAIL", raising=False)
    monkeypatch.delenv("RESEND_FROM_SUPPORT", raising=False)
    monkeypatch.setenv("PESAGUARD_EMAIL_PROVIDER", "smtp")

    def deliver(**kwargs):
        captured.append(kwargs)
        return type("MailResult", (), {"ok": True, "error_code": None, "message_id": None})()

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
    assert request["from_email"] is None
    assert request["reply_to"] == "support@pesaguard.co.ke"


def test_otp_mailer_uses_window_scoped_idempotency_and_never_logs_code(monkeypatch, caplog):
    import communications.mailer as mailer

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
    assert "483921" in captured[0].message
    assert "This code expires in 5 minutes." in captured[0].message
    assert "support@pesaguard.co.ke" in captured[0].message
    assert "safely ignore this email" in captured[0].message
    assert "483921" in captured[0].variables["html"]
    assert "This code expires in 5 minutes." in captured[0].variables["html"]
    assert "support@pesaguard.co.ke" in captured[0].variables["html"]
    assert "safely ignore this email" in captured[0].variables["html"]
    assert "483921" not in caplog.text


def test_new_verification_code_email_has_high_contrast_html_and_plain_text_safety_copy(
    monkeypatch, caplog,
):
    from communications import mailer

    captured = []
    monkeypatch.setenv("RESEND_REPLY_TO", "wrong@example.test")
    monkeypatch.setenv("SMTP_PASSWORD", "private-app-password")

    def deliver(request):
        captured.append(request)
        return type("ProviderResult", (), {"provider_message_id": "mail-resend-1"})()

    _stub_mailer_provider(monkeypatch, mailer, deliver)
    result = mailer.send_resend_otp_email(
        to="alex@example.test",
        code="739204",
        expires_in_minutes=5,
        user_id="user-7",
        otp_window_id="window-resend",
    )

    assert result.ok is True
    request = captured[0]
    markup = request.variables["html"]
    text = request.message
    for version in (markup, text):
        assert "739204" in version
        assert "This code expires in 5 minutes." in version
        assert "support@pesaguard.co.ke" in version
        assert "safely ignore this email" in version
        assert "never share your verification code with anyone" in version
    assert "Your new verification code" in markup
    assert "Email Verification" in markup
    assert "role=\"presentation\"" in markup
    assert "font-variant-numeric:tabular-nums" in markup
    assert "#145c3d" in markup
    assert "TextBee" not in markup + text
    assert "SMS" not in markup + text
    icon_reference = 'src="http://localhost:5173/pesaguard-brand-mark-email.png"'
    assert "http://" not in markup.replace(icon_reference, "") + text
    assert "https://" not in markup.replace(icon_reference, "") + text
    assert request.variables["reply_to"] == "support@pesaguard.co.ke"
    assert "739204" not in caplog.text
    assert "private-app-password" not in caplog.text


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
        dashboard_url="http://localhost:5173/onboarding",
        user_id="user-7",
    )
    login = mailer.send_new_login_detected_email(
        to="alex@example.test",
        user_id="user-7",
        login_event_id="session-9",
        observation=mailer.SecurityNoticeObservation("8.8.4.4", "Chrome on Windows"),
        occurred_at=datetime(2026, 11, 26, 2, 30, 0, tzinfo=UTC),
    )

    assert welcome.ok is True
    assert captured[0].idempotency_key == "welcome-email/user-7"
    assert "Alex Example" in captured[0].message
    assert login.ok is True
    assert captured[1].idempotency_key == "login-alert/user-7/session-9"
    assert captured[0].variables["from_email"] == "PesaGuard <welcome@pesaguard.co.ke>"
    assert captured[1].variables["from_email"] == "PesaGuard Security <security@pesaguard.co.ke>"
    assert all(value in captured[1].message for value in ("8.8.4.4", "Client-reported browser/platform", "Chrome on Windows"))
    assert "26 Nov 2026, 02:30:00 UTC" in captured[1].message
    assert "26 Nov 2026, 05:30:00 EAT" in captured[1].message
    assert "Review active sessions" in captured[1].variables["html"]
    assert "mock" not in captured[1].message.lower()


def test_welcome_email_renders_safe_actionable_html_and_plain_text(monkeypatch, caplog):
    from communications import mailer

    captured = []
    monkeypatch.setenv("RESEND_REPLY_TO", "wrong@example.test")
    monkeypatch.setenv("SMTP_PASSWORD", "private-app-password")

    def deliver(request):
        captured.append(request)
        return type("ProviderResult", (), {"provider_message_id": "welcome-message-1"})()

    _stub_mailer_provider(monkeypatch, mailer, deliver)
    result = mailer.send_welcome_onboarding_email(
        to="alex@example.test",
        full_name='Alex <img src=x onerror="alert(1)">',
        dashboard_url="http://localhost:5173/onboarding?access_token=welcome-private-token",
        user_id="user-7",
    )

    assert result.ok is True
    request = captured[0]
    markup = request.variables["html"]
    text = request.message
    required_content = (
        "PesaGuard",
        "Organization Profile",
        "Documents",
        "Verification",
        "Optional M-Pesa setup",
        "Review",
        "Submission",
        "track your application in PesaGuard",
        "approved and your workspace is activated",
        "http://localhost:5173/onboarding",
        "support@pesaguard.co.ke",
    )
    for version in (markup, text):
        for value in required_content:
            assert value in version
        assert "TextBee" not in version
        assert "SMS" not in version
        assert "welcome-private-token" not in version
    assert "Welcome to PesaGuard" in markup
    assert "Continue workspace setup" in markup
    assert 'href="http://localhost:5173/onboarding"' in markup
    assert "Continue workspace setup: http://localhost:5173/onboarding" in text
    assert "Hello Alex &lt;img src=x onerror=&quot;alert(1)&quot;&gt;" in markup
    assert "<img src=x" not in markup
    assert markup.replace(
        'src="http://localhost:5173/pesaguard-brand-mark-email.png"',
        "",
    ).count("http://") == 1
    assert text.count("http://") == 1
    assert request.variables["reply_to"] == "support@pesaguard.co.ke"
    assert "welcome-private-token" not in caplog.text
    assert "private-app-password" not in caplog.text
    assert mailer._safe_workspace_url("https://evil.example/onboarding") == (
        "http://localhost:5173/onboarding"
    )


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
        to="alex@example.test", full_name="Alex", dashboard_url="http://localhost:5173/onboarding",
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
    monkeypatch.setenv("RESEND_REPLY_TO", "wrong@example.test")
    captured = {}

    class Response:
        status_code = 200

        @staticmethod
        def json():
            return {"data": {"id": "resend-message-9"}, "error": None}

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
                "reply_to": "wrong@example.test",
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
    payload = captured["json"]
    assert {key: value for key, value in payload.items() if key != "html"} == {
        "from": "PesaGuard Verification <otp@pesaguard.co.ke>",
        "to": ["recipient@example.test"],
        "subject": "Verify your account",
        "text": "Verification message",
        "reply_to": "support@pesaguard.co.ke",
    }
    assert 'data-pesaguard-email-shell="1"' in payload["html"]
    assert 'src="http://localhost:5173/pesaguard-brand-mark-email.png"' in payload["html"]
    assert "<p>Verification message</p>" in payload["html"]


def test_resend_fallback_renderer_uses_the_shared_pesaguard_icon():
    from communications.providers.resend import ResendEmailProvider

    markup = ResendEmailProvider._render_html("Account update", "Message body", {})

    assert 'data-pesaguard-email-shell="1"' in markup
    assert 'src="http://localhost:5173/pesaguard-brand-mark-email.png"' in markup
    assert ">P</td>" not in markup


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


def test_resend_provider_rejects_embedded_error_even_with_data_id(monkeypatch, caplog):
    from communications.core.enums import CommunicationChannel
    from communications.core.exceptions import PermanentCommunicationError
    from communications.core.interfaces import NotificationRequest
    from communications.providers.resend import ResendEmailProvider

    monkeypatch.setenv("RESEND_API_KEY", "re_test_provider_key_123")

    class Response:
        status_code = 200

        @staticmethod
        def json():
            return {
                "data": {"id": "resend-message-10"},
                "error": {
                    "name": "validation_error",
                    "statusCode": 400,
                    "message": "Code 483921 could not be sent to alex@example.test.",
                },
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
        variables={
            "from_email": "otp@pesaguard.co.ke",
            "purpose": "EMAIL_VERIFY",
        },
    )

    with caplog.at_level("ERROR"), pytest.raises(PermanentCommunicationError):
        ResendEmailProvider().send(request)

    assert "errorCode=PROVIDER_REJECTED" in caplog.text
    assert "errorName=validation_error" in caplog.text
    assert "statusCode=400" in caplog.text
    assert "483921" not in caplog.text
    assert "alex@example.test" not in caplog.text


def test_resend_success_does_not_attempt_smtp(monkeypatch):
    from communications import mailer
    from communications.core.interfaces import ProviderMessage

    calls = []

    class Resend:
        def send(self, request):
            calls.append(("resend", request))
            return ProviderMessage("resend", "resend-1", "accepted")

    monkeypatch.setenv("RESEND_API_KEY", "re_test_key")
    monkeypatch.setattr(mailer, "build_resend_email_provider", lambda **_kwargs: Resend())
    monkeypatch.setattr(
        mailer,
        "build_smtp_email_provider",
        lambda: pytest.fail("SMTP must not be called after Resend succeeds"),
    )

    result = mailer.send_verification_otp_email(
        to="alex@example.test",
        code="483921",
        expires_in_minutes=5,
        user_id="user-7",
        otp_window_id="window-success",
    )

    assert result.ok is True
    assert result.provider == "resend"
    assert result.fallback_used is False
    assert [name for name, _request in calls] == ["resend"]


def test_explicit_smtp_diagnostic_bypasses_resend(monkeypatch):
    from communications import mailer
    from communications.core.interfaces import ProviderMessage

    calls = []

    class SMTP:
        def send(self, request):
            calls.append(request)
            return ProviderMessage("smtp", "smtp-diagnostic-1", "accepted")

    monkeypatch.setenv("PESAGUARD_EMAIL_DIAGNOSTIC_PROVIDER", "smtp")
    monkeypatch.setenv("RESEND_API_KEY", "re_test_key")
    monkeypatch.setattr(
        mailer,
        "build_resend_email_provider",
        lambda **_kwargs: pytest.fail("explicit SMTP diagnostics must bypass Resend"),
    )
    monkeypatch.setattr(mailer, "build_smtp_email_provider", lambda: SMTP())

    result = mailer.send_verification_otp_email(
        to="alex@example.test",
        code="483921",
        expires_in_minutes=5,
        user_id="user-7",
        otp_window_id="window-smtp-diagnostic",
    )

    assert result.ok is True
    assert result.provider == "smtp"
    assert result.fallback_used is False
    assert len(calls) == 1
    request = calls[0]
    assert request.variables["subject"].startswith("[TEST ONLY] ")
    assert "Synthetic delivery check" in request.message
    assert "Synthetic delivery check" in request.variables["html"]


def test_resend_failure_uses_smtp_with_same_otp_and_idempotency_key(monkeypatch, caplog):
    from communications import mailer
    from communications.core.exceptions import PermanentCommunicationError
    from communications.core.interfaces import ProviderMessage

    requests = []

    class Resend:
        def send(self, request):
            requests.append(("resend", request))
            raise PermanentCommunicationError(
                "Resend rejected code 483921 for alex@example.test",
                code="PROVIDER_REJECTED",
            )

    class SMTP:
        def send(self, request):
            requests.append(("smtp", request))
            return ProviderMessage("smtp", "smtp-1", "accepted")

    monkeypatch.setenv("RESEND_API_KEY", "re_test_key")
    monkeypatch.setenv("SMTP_PASSWORD", "smtp-private-password")
    monkeypatch.setattr(mailer, "build_resend_email_provider", lambda **_kwargs: Resend())
    monkeypatch.setattr(mailer, "build_smtp_email_provider", lambda: SMTP())

    result = mailer.send_verification_otp_email(
        to="alex@example.test",
        code="483921",
        expires_in_minutes=5,
        user_id="user-7",
        otp_window_id="window-fallback",
    )

    assert result.ok is True
    assert result.provider == "smtp"
    assert result.fallback_used is True
    assert requests[0][0] == "resend"
    assert requests[1][0] == "smtp"
    assert requests[0][1] is requests[1][1]
    assert requests[0][1].idempotency_key == "otp-email-verify-user-7-window-fallback"
    assert "483921" in requests[0][1].message
    assert "step=resend_primary" in caplog.text
    assert "alex@example.test" not in caplog.text
    assert "483921" not in caplog.text
    assert "smtp-private-password" not in caplog.text


def test_missing_resend_and_smtp_failure_returns_sanitized_failure(monkeypatch, caplog):
    from communications import mailer
    from communications.core.exceptions import TransientCommunicationError

    class SMTP:
        def send(self, request):
            raise TransientCommunicationError(
                "SMTP connection failed while handling 483921 for alex@example.test",
                code="SMTP_DELIVERY_FAILED",
            )

    monkeypatch.delenv("RESEND_API_KEY", raising=False)
    monkeypatch.setenv("SMTP_PASSWORD", "smtp-private-password")
    monkeypatch.setattr(
        mailer,
        "build_smtp_email_provider",
        lambda: SMTP(),
    )

    result = mailer.send_verification_otp_email(
        to="alex@example.test",
        code="483921",
        expires_in_minutes=5,
        user_id="user-7",
        otp_window_id="window-failure",
    )

    assert result.ok is False
    assert result.provider == "none"
    assert result.fallback_used is True
    assert "PROVIDER_NOT_CONFIGURED" in result.error_reason
    assert "SMTP_DELIVERY_FAILED" in result.error_reason
    assert "alex@example.test" not in caplog.text
    assert "483921" not in caplog.text
    assert "smtp-private-password" not in caplog.text
    assert "step=smtp_fallback" in caplog.text


def test_last_auth_delivery_errors_preserve_sanitized_provider_details(monkeypatch):
    from communications import mailer
    from communications.core.exceptions import (
        PermanentCommunicationError,
        TransientCommunicationError,
    )

    monkeypatch.setitem(mailer._LAST_AUTH_DELIVERY_ERRORS, "resend", None)
    monkeypatch.setitem(mailer._LAST_AUTH_DELIVERY_ERRORS, "smtp", None)

    class Resend:
        def send(self, _request):
            raise PermanentCommunicationError(
                "Resend rejected the email",
                code="PROVIDER_NOT_CONFIGURED",
                status_code=403,
                error_name="validation_error",
                provider_message="Code 483921 for alex@example.test; token re_private_key.",
            )

    class SMTP:
        def send(self, _request):
            raise TransientCommunicationError(
                "SMTP connection failed",
                code="SMTP_DELIVERY_FAILED",
                error_name="OSError",
                provider_message="[Errno 101] Network is unreachable; SMTP password smtp-private-password.",
            )

    monkeypatch.setenv("RESEND_API_KEY", "re_private_key")
    monkeypatch.setenv("SMTP_PASSWORD", "smtp-private-password")
    monkeypatch.setattr(mailer, "build_resend_email_provider", lambda **_kwargs: Resend())
    monkeypatch.setattr(mailer, "build_smtp_email_provider", lambda: SMTP())

    result = mailer.send_verification_otp_email(
        to="alex@example.test",
        code="483921",
        expires_in_minutes=5,
        user_id="user-7",
        otp_window_id="window-diagnostics",
    )

    errors = mailer.last_auth_delivery_errors()
    assert result.ok is False
    assert errors["resend"]["errorCode"] == "PROVIDER_NOT_CONFIGURED"
    assert errors["resend"]["errorName"] == "validation_error"
    assert errors["resend"]["statusCode"] == 403
    assert "Code [redacted]" in errors["resend"]["message"]
    assert "alex@example.test" not in str(errors)
    assert "re_private_key" not in str(errors)
    assert "smtp-private-password" not in str(errors)
    assert errors["smtp"]["errorCode"] == "SMTP_DELIVERY_FAILED"
    assert errors["smtp"]["errorName"] == "OSError"
    assert errors["smtp"]["statusCode"] is None
    assert "Network is unreachable" in errors["smtp"]["message"]


@pytest.mark.parametrize(
    ("send_email", "kwargs", "expected_event"),
    [
        (
            "send_password_reset_otp_email",
            {
                "to": "alex@example.test",
                "code": "483921",
                "expires_in_minutes": 5,
                "user_id": "user-7",
                "otp_window_id": "window-reset",
            },
            "PASSWORD_RESET_OTP",
        ),
        (
            "send_login_security_otp_email",
            {
                "to": "alex@example.test",
                "code": "483921",
                "expires_at": datetime(2026, 11, 26, tzinfo=UTC),
                "user_id": "user-7",
                "otp_window_id": "window-login",
            },
            "LOGIN_2FA_OTP",
        ),
        (
            "send_password_reset_email",
            {
                "to": "alex@example.test",
                "reset_url": "http://localhost:5173/reset-password?token=sample-reset-token-0123456789-abcdefgh",
                "user_id": "user-7",
                "reset_id": "reset-7",
            },
            "password_reset_link",
        ),
    ],
)
def test_auth_delivery_diagnostics_capture_reset_and_login_email_failures(
    monkeypatch, send_email, kwargs, expected_event
):
    from communications import mailer
    from communications.core.exceptions import TransientCommunicationError

    monkeypatch.setitem(mailer._LAST_AUTH_DELIVERY_ERRORS, "resend", None)
    monkeypatch.setitem(mailer._LAST_AUTH_DELIVERY_ERRORS, "smtp", None)

    class FailedProvider:
        def send(self, _request):
            raise TransientCommunicationError(
                "Provider unavailable",
                code="PROVIDER_UNAVAILABLE",
            )

    monkeypatch.setenv("RESEND_API_KEY", "test-resend-key")
    monkeypatch.delenv("PESAGUARD_EMAIL_DIAGNOSTIC_PROVIDER", raising=False)
    monkeypatch.setattr(mailer, "build_resend_email_provider", lambda **_kwargs: FailedProvider())
    monkeypatch.setattr(mailer, "build_smtp_email_provider", lambda: FailedProvider())

    result = getattr(mailer, send_email)(**kwargs)

    errors = mailer.last_auth_delivery_errors()
    assert result.ok is False
    assert errors["resend"]["event"] == expected_event
    assert errors["smtp"]["event"] == expected_event
    assert "483921" not in str(errors)
    assert "sample-reset-token" not in str(errors)



def test_invitation_resends_have_distinct_keys_without_changing_initial_send(monkeypatch):
    from communications import mailer

    captured = []

    def deliver(request):
        captured.append(request)
        return type("ProviderResult", (), {"provider_message_id": "invite-email"})()

    _stub_mailer_provider(monkeypatch, mailer, deliver)
    for token, event_id in (
        ("A" * 48, None),
        ("B" * 48, "resend-first"),
        ("B" * 48, "resend-first"),
        ("C" * 48, "resend-second"),
    ):
        assert mailer.send_team_invite_email(
            to="person@example.test",
            invitation_id="invite-1",
            organization_id="org-1",
            workspace_name="Workspace",
            invited_by="Admin",
            invite_url=f"http://localhost:5173/accept-invite?token={token}",
            delivery_event_id=event_id,
        ).ok

    base = "team-invite/org-1/invite-1"
    assert [request.idempotency_key for request in captured] == [
        base, f"{base}/resend-first", f"{base}/resend-first", f"{base}/resend-second",
    ]
    for request in captured:
        assert not any(c * 48 in request.idempotency_key for c in "ABC")


def test_email_action_buttons_use_registered_dashboard_routes_and_match_plain_text(monkeypatch):
    from urllib.parse import parse_qs, urlsplit
    import re

    from communications import mailer

    captured = []

    def deliver(request):
        captured.append(request)
        return type("ProviderResult", (), {"provider_message_id": f"mail-{len(captured)}"})()

    _stub_mailer_provider(monkeypatch, mailer, deliver)
    token = "A" * 48

    mailer.send_welcome_onboarding_email(
        to="person@example.test", full_name="Person",
        dashboard_url="http://localhost:5173/onboarding", user_id="user-1",
    )
    mailer.send_password_reset_email(
        to="person@example.test",
        reset_url=f"http://localhost:5173/reset-password?token={token}",
        user_id="user-1", reset_id="reset-1",
    )
    mailer.send_team_invite_email(
        to="person@example.test", invitation_id="invite-1",
        workspace_name="Workspace", invited_by="Admin",
        invite_url=f"http://localhost:5173/accept-invite?token={token}",
    )
    mailer.send_org_verification_status_email(
        to="person@example.test", organization_id="org-1", event_id="event-1",
        organization_name="Workspace", status="NEEDS_ATTENTION", details="",
        dashboard_url="http://localhost:5173/onboarding",
    )
    mailer.send_workspace_activated_email(
        to="person@example.test", user_id="user-1", event_id="event-2",
        workspace_name="Workspace", dashboard_url="http://localhost:5173/workspace",
    )
    mailer.send_new_login_detected_email(
        to="person@example.test", user_id="user-1", login_event_id="event-3",
    )
    mailer.send_password_changed_email(to="person@example.test", user_id="user-1", event_id="event-4")
    mailer.send_credentials_changed_email(
        to="person@example.test", user_id="user-1", event_id="event-5",
        credential_label="API key",
    )
    mailer.send_security_alert_email(
        to="person@example.test", user_id="user-1", event_id="event-6",
        alert_type="security_event",
    )
    mailer.send_onboarding_saved_reminder_email(
        to="person@example.test", user_id="user-1", event_id="event-7",
        workspace_name="Workspace", dashboard_url="http://localhost:5173/onboarding",
    )
    mailer.send_mpesa_source_alert_email(
        to="person@example.test", tenant_id="tenant-1", event_id="event-8",
        workspace_name="Workspace", source_type="Paybill", issue="credentials",
        dashboard_url="http://localhost:5173/integrations",
    )
    mailer.send_reconciliation_digest_email(
        to="person@example.test", tenant_id="tenant-1", event_id="event-9",
        workspace_name="Workspace", period_label="2026-11",
        matched_count=4, unmatched_count=1, exception_count=1,
        dashboard_url="http://localhost:5173/reconciliation",
    )
    mailer.send_reconciliation_mismatch_email(
        to="person@example.test", tenant_id="tenant-1", event_id="event-10",
        transaction_reference="MPESA-123", summary="Needs review",
    )
    mailer.send_webhook_failure_email(
        to="person@example.test", tenant_id="tenant-1", event_id="event-11",
        webhook_id="webhook-1", attempts=3, error_summary="Delivery failed",
    )

    assert len(captured) == 14
    expected = {
        "/onboarding",
        "/reset-password",
        "/forgot-password",
        "/accept-invite",
        "/onboarding/documents",
        "/dashboard",
        "/login",
        "/data-sources",
        "/exceptions",
        "/webhooks",
        "/reconciliation",
    }
    observed = set()
    for request in captured:
        markup = request.variables["html"]
        text = request.message
        for href in re.findall(r'href="([^"]+)"', markup):
            if not href.startswith("http://localhost:5173"):
                continue
            parsed = urlsplit(href)
            assert parsed.scheme == "http"
            assert parsed.netloc == "localhost:5173"
            assert parsed.fragment == ""
            query = parse_qs(parsed.query)
            if parsed.path in {"/reset-password", "/accept-invite"}:
                assert set(query) == {"token"}
                assert len(query["token"]) == 1
            elif parsed.path == "/login":
                assert query in ({"next": ["/security"]}, {"next": ["/active-sessions"]})
            elif parsed.path == "/data-sources":
                assert query == {"setup": ["mpesa"]}
            else:
                assert query == {}
            observed.add(parsed.path)
            assert href in text

    assert expected.issubset(observed)
    webhook_request = next(
        request for request in captured
        if request.variables.get("subject") == "A PesaGuard connection needs attention"
    )
    assert 'href="http://localhost:5173/webhooks"' in webhook_request.variables["html"]
    assert "http://localhost:5173/webhooks" in webhook_request.message

    security_handoffs = [
        urlsplit(href)
        for request in captured
        for href in re.findall(r'href="([^"]+)"', request.variables["html"])
        if href.startswith("http://localhost:5173/login?")
    ]
    assert security_handoffs
    assert {parse_qs(url.query)["next"][0] for url in security_handoffs} == {"/security", "/active-sessions"}



def test_workspace_activation_email_opens_dashboard_without_claiming_mpesa_connected():
    from communications import mailer

    rendered = mailer.render_workspace_activated_email(
        workspace_name="Example <SACCO>",
        dashboard_url="http://localhost:5173/onboarding/status",
    )
    assert rendered.subject == "Your PesaGuard workspace is active"
    assert 'href="http://localhost:5173/dashboard"' in rendered.html
    assert "Open dashboard: http://localhost:5173/dashboard" in rendered.text
    assert "Example &lt;SACCO&gt;" in rendered.html
    for content in (rendered.html, rendered.text):
        assert "Connect M-Pesa if you skipped setup." in content
        assert "Import your ledger records." in content
        assert "Review matching rules" in content
        assert "ready for M-Pesa reconciliation" not in content
        assert "/onboarding/status" not in content

    unsafe = mailer.render_workspace_activated_email(
        workspace_name="Example",
        dashboard_url="https://evil.example/dashboard?token=must-not-leak",
    )
    assert "http://localhost:5173/dashboard" in unsafe.text
    assert "must-not-leak" not in unsafe.text + unsafe.html


def test_saved_onboarding_reminder_links_to_resume_and_keeps_mpesa_optional(monkeypatch):
    from communications import mailer

    captured = []

    def deliver(request):
        captured.append(request)
        return type("ProviderResult", (), {"provider_message_id": "draft-email"})()

    _stub_mailer_provider(monkeypatch, mailer, deliver)
    result = mailer.send_onboarding_saved_reminder_email(
        to="person@example.test",
        user_id="user-1",
        event_id="draft-1",
        workspace_name="Workspace",
        dashboard_url="http://localhost:5173/onboarding",
    )
    assert result.ok
    for content in (captured[0].message, captured[0].variables["html"]):
        assert "pick up where you left off" in content
        assert "You can skip M-Pesa setup" in content
        assert "http://localhost:5173/onboarding" in content
        assert "reconciliation rules, and access settings" not in content


def test_workspace_email_url_maps_legacy_workspace_to_registered_dashboard_route(monkeypatch):
    from communications import mailer

    assert mailer._safe_workspace_url("http://localhost:5173/workspace") == (
        "http://localhost:5173/dashboard"
    )
    assert mailer._safe_workspace_url("http://localhost:5173/integrations") == (
        "http://localhost:5173/integrations"
    )
    assert mailer._safe_workspace_url("http://localhost:5173/reconciliation") == (
        "http://localhost:5173/reconciliation"
    )
    assert mailer._safe_workspace_url(
        "http://localhost:5173/onboarding?access_token=should-not-leak"
    ) == "http://localhost:5173/onboarding"
    assert mailer._safe_workspace_url(
        "http://localhost:5173/not-a-real-route",
        fallback_path="/integrations",
    ) == "http://localhost:5173/integrations"
    assert mailer._safe_workspace_url(
        "https://attacker.example/integrations",
        fallback_path="/reconciliation",
    ) == "http://localhost:5173/reconciliation"
    assert mailer._safe_workspace_url(
        "http://localhost:5173/reconciliation?token=private",
        fallback_path="/reconciliation",
    ) == "http://localhost:5173/reconciliation"


def test_organization_verification_email_uses_the_requested_dashboard_origin(monkeypatch):
    from communications import mailer

    captured = []

    def deliver(request):
        captured.append(request)
        return type("ProviderResult", (), {"provider_message_id": "mail-org"})()

    _stub_mailer_provider(monkeypatch, mailer, deliver)
    mailer.send_org_verification_status_email(
        to="person@example.test",
        organization_id="org-1",
        event_id="event-1",
        organization_name="Workspace",
        status="NEEDS_ATTENTION",
        details="",
        dashboard_url="http://localhost:5173/onboarding",
    )

    markup = captured[0].variables["html"]
    assert 'href="http://localhost:5173/onboarding/documents"' in markup
    assert "http://localhost:5173/onboarding/documents" in captured[0].message

def test_onboarding_completed_email_links_to_review_status_not_dashboard(monkeypatch):
    from communications import mailer

    captured = []

    def deliver(request):
        captured.append(request)
        return type("ProviderResult", (), {"provider_message_id": "mail-review-1"})()

    _stub_mailer_provider(monkeypatch, mailer, deliver)
    result = mailer.send_onboarding_completed_email(
        to="person@example.test",
        user_id="user-review-1",
        event_id="event-review-1",
        workspace_name="Pending Workspace",
        dashboard_url="http://localhost:5173/dashboard",
    )

    assert result.ok is True
    assert len(captured) == 1
    html = captured[0].variables["html"]
    text = captured[0].message
    expected_url = "http://localhost:5173/onboarding/status"
    assert expected_url in html
    assert expected_url in text
    assert "administrator approval" in text.lower()
    assert "workspace is active and ready" not in text.lower()
    assert "/dashboard" not in html



@pytest.mark.parametrize("path", ["/accept-invite", "/reset-password"])
def test_one_time_mail_uses_only_the_matching_first_party_environment(monkeypatch, path):
    import communications.mailer as mailer

    token = "synthetic-" + "x" * 36
    stage = "https://app.staging.pesaguard.co.ke"
    production = "https://app.pesaguard.co.ke"
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "staging")
    monkeypatch.delenv("PESAGUARD_APP_URL", raising=False)
    assert mailer._safe_one_time_url(f"{stage}{path}?token={token}", path=path) == f"{stage}{path}?token={token}"
    monkeypatch.setenv("PESAGUARD_APP_URL", stage)
    expected = f"{stage}{path}?token={token}"
    assert mailer._safe_one_time_url(expected, path=path) == expected
    assert mailer._safe_one_time_url(f"{production}{path}?token={token}", path=path) is None
    assert mailer._safe_one_time_url(f"{stage}:bad{path}?token={token}", path=path) is None
    assert mailer._safe_one_time_url(expected + "&redirect=elsewhere", path=path) is None
    assert mailer._safe_workspace_url(production + "/dashboard", fallback_path="/dashboard") == stage + "/dashboard"
    assert mailer._safe_workspace_url(stage + "/dashboard") == stage + "/dashboard"

    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    monkeypatch.setenv("PESAGUARD_APP_URL", production)
    assert mailer._safe_one_time_url(expected, path=path) is None
    assert mailer._safe_one_time_url(f"{production}{path}?token={token}", path=path) == f"{production}{path}?token={token}"
