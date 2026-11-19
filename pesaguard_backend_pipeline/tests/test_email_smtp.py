from __future__ import annotations

import smtplib

import pytest

from pesaguard_backend_pipeline.communications.core.enums import CommunicationChannel
from pesaguard_backend_pipeline.communications.core.exceptions import (
    PermanentCommunicationError,
)
from pesaguard_backend_pipeline.communications.core.interfaces import (
    NotificationRequest,
)
from pesaguard_backend_pipeline.communications.providers import smtp


def _request() -> NotificationRequest:
    return NotificationRequest(
        tenant_id="test",
        recipient="recipient@example.com",
        message="Plain text body",
        channel=CommunicationChannel.EMAIL,
        idempotency_key="verification/user-1/otp-1",
        variables={
            "from_email": "PesaGuard Verification <otp@pesaguard.co.ke>",
            "reply_to": "support@pesaguard.co.ke",
            "subject": "Verify your account",
            "html": "<p>Plain text body</p>",
            "purpose": "EMAIL_VERIFY",
        },
    )


def _smtp_environment(monkeypatch):
    monkeypatch.setenv("SMTP_HOST", "smtp.example.com")
    monkeypatch.setenv("SMTP_PORT", "587")
    monkeypatch.setenv("SMTP_USERNAME", "support@pesaguard.co.ke")
    monkeypatch.setenv("SMTP_PASSWORD", "test-password")
    monkeypatch.setenv("SMTP_FROM_EMAIL", "support@pesaguard.co.ke")
    monkeypatch.setenv("SMTP_FROM_NAME", "PesaGuard")
    monkeypatch.setenv("SMTP_USE_SSL", "false")
    monkeypatch.setenv("SMTP_STARTTLS", "true")


def test_smtp_provider_sends_multipart_email_over_starttls(monkeypatch):
    _smtp_environment(monkeypatch)
    calls = {}

    class FakeSMTP:
        def __init__(self, host, port, *, timeout):
            calls["connection"] = (host, port, timeout)
            self.ehlo_count = 0

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def has_extn(self, name):
            assert self.ehlo_count == 1
            return name == "starttls"

        def starttls(self, *, context):
            calls["starttls"] = context

        def ehlo(self):
            self.ehlo_count += 1
            calls["ehlo_count"] = calls.get("ehlo_count", 0) + 1

        def login(self, username, password):
            calls["login"] = (username, password)

        def send_message(self, message):
            calls["message"] = message
            return {}

    monkeypatch.setattr(smtp.smtplib, "SMTP", FakeSMTP)
    provider = smtp.SMTPEmailProvider()
    result = provider.send(_request())

    message = calls["message"]
    assert calls["connection"] == ("smtp.example.com", 587, 10.0)
    assert calls["starttls"] is not None
    assert calls["ehlo_count"] == 2
    assert calls["login"] == ("support@pesaguard.co.ke", "test-password")
    assert str(message["From"]) == "PesaGuard <support@pesaguard.co.ke>"
    assert str(message["To"]) == "recipient@example.com"
    assert str(message["Reply-To"]) == "support@pesaguard.co.ke"
    assert message.get_body(preferencelist=("plain",)).get_content().strip() == "Plain text body"
    assert message.get_body(preferencelist=("html",)).get_content().strip() == "<p>Plain text body</p>"
    assert result.provider == "smtp"
    assert result.status == "accepted"
    assert result.provider_message_id in str(message["Message-ID"])
    repeated = provider.send(_request())
    assert repeated.provider_message_id == result.provider_message_id


def test_smtp_provider_fails_loudly_when_configuration_is_missing(monkeypatch):
    for key in ("SMTP_HOST", "SMTP_PORT", "SMTP_USERNAME", "SMTP_PASSWORD"):
        monkeypatch.delenv(key, raising=False)

    with pytest.raises(PermanentCommunicationError, match="SMTP configuration is missing") as error:
        smtp.SMTPEmailProvider().send(_request())

    assert error.value.code == "SMTP_CONFIGURATION_ERROR"


def test_smtp_provider_aligns_from_with_configured_google_account(monkeypatch):
    _smtp_environment(monkeypatch)
    monkeypatch.setenv("SMTP_USERNAME", "account@gmail.com")
    monkeypatch.setenv("SMTP_FROM_EMAIL", "account@gmail.com")
    calls = {}

    class FakeSMTP:
        def __init__(self, *_args, **_kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def has_extn(self, _name):
            return True

        def starttls(self, **_kwargs):
            pass

        def ehlo(self):
            pass

        def login(self, *_args):
            pass

        def send_message(self, message):
            calls["from"] = str(message["From"])
            return {}

    monkeypatch.setattr(smtp.smtplib, "SMTP", FakeSMTP)
    smtp.SMTPEmailProvider().send(_request())
    assert calls["from"] == "PesaGuard <account@gmail.com>"


def test_smtp_use_tls_alias_enables_starttls(monkeypatch):
    _smtp_environment(monkeypatch)
    monkeypatch.setenv("SMTP_USE_TLS", "true")
    monkeypatch.setenv("SMTP_STARTTLS", "false")
    calls = {"starttls": False}

    class FakeSMTP:
        def __init__(self, *_args, **_kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def has_extn(self, _name):
            return True

        def starttls(self, **_kwargs):
            calls["starttls"] = True

        def ehlo(self):
            pass

        def login(self, *_args):
            pass

        def send_message(self, _message):
            return {}

    monkeypatch.setattr(smtp.smtplib, "SMTP", FakeSMTP)
    smtp.SMTPEmailProvider().send(_request())
    assert calls["starttls"] is True


def test_smtp_verify_checks_tls_auth_and_server_response(monkeypatch):
    _smtp_environment(monkeypatch)
    calls = []

    class FakeSMTP:
        def __init__(self, *_args, **_kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def has_extn(self, _name):
            return True

        def starttls(self, **_kwargs):
            calls.append("starttls")

        def ehlo(self):
            calls.append("ehlo")

        def login(self, username, password):
            calls.append(("login", username, password))

        def noop(self):
            calls.append("noop")
            return 250, b"ok"

    monkeypatch.setattr(smtp.smtplib, "SMTP", FakeSMTP)
    smtp.SMTPEmailProvider().verify()
    assert calls[0] == "ehlo"
    assert "starttls" in calls
    assert calls[-1] == "noop"
    assert ("login", "support@pesaguard.co.ke", "test-password") in calls


def test_smtp_authentication_failure_does_not_expose_credentials(monkeypatch):
    _smtp_environment(monkeypatch)

    class FakeSMTP:
        def __init__(self, *_args, **_kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def has_extn(self, _name):
            return True

        def starttls(self, **_kwargs):
            pass

        def ehlo(self):
            pass

        def login(self, *_args):
            raise smtplib.SMTPAuthenticationError(535, b"secret")

    monkeypatch.setattr(smtp.smtplib, "SMTP", FakeSMTP)

    with pytest.raises(PermanentCommunicationError, match="SMTP authentication failed") as error:
        smtp.SMTPEmailProvider().send(_request())

    assert error.value.code == "SMTP_AUTHENTICATION_FAILED"
    assert "test-password" not in str(error.value)
