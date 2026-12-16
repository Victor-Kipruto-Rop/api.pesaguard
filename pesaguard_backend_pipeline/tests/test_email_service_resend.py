from __future__ import annotations

from unittest.mock import Mock

import email_service
from communications.providers import resend


def test_resend_transport_uses_api_key_idempotency_and_list_unsubscribe(monkeypatch):
    monkeypatch.setenv("PESAGUARD_EMAIL_PROVIDER", "resend")
    monkeypatch.setenv("PESAGUARD_EMAIL_RECIPIENT_OVERRIDE", "")
    monkeypatch.setenv("RESEND_API_KEY", "re_test_api_key")
    monkeypatch.setenv("RESEND_FROM_EMAIL", "status@pesaguard.co.ke")
    monkeypatch.setenv("RESEND_REPLY_TO", "support@pesaguard.co.ke")
    monkeypatch.delenv("SMTP_HOST", raising=False)
    monkeypatch.delenv("SMTP_FROM_EMAIL", raising=False)

    response = Mock()
    response.status_code = 200
    response.json.return_value = {"id": "re_status_message_123"}
    request = Mock(return_value=response)
    monkeypatch.setattr(resend.requests, "post", request)

    mailer = email_service.EmailService(max_workers=1)
    try:
        assert mailer.configuration_error() is None
        success, provider_id = mailer.send_email(
            "subscriber@example.com",
            "PesaGuard status update",
            "<p>Operational update</p>",
            "Operational update",
            idempotency_key="status-subscription-event-key",
            headers={
                "List-Unsubscribe": "<https://status.pesaguard.co.ke/?unsubscribe=token>",
                "List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
            },
            tags=[{"name": "product", "value": "status"}],
        )
    finally:
        mailer._executor.shutdown(wait=True)

    assert success is True
    assert provider_id == "re_status_message_123"
    args, kwargs = request.call_args
    assert args == ("https://api.resend.com/emails",)
    assert kwargs["headers"]["Authorization"] == "Bearer re_test_api_key"
    assert kwargs["headers"]["Idempotency-Key"] == "status-subscription-event-key"
    assert kwargs["json"]["from"] == "PesaGuard <status@pesaguard.co.ke>"
    assert kwargs["json"]["to"] == ["subscriber@example.com"]
    assert kwargs["json"]["headers"]["List-Unsubscribe-Post"] == "List-Unsubscribe=One-Click"
    assert kwargs["json"]["tags"][0]["value"] == "status"


def test_email_recipient_override_is_opt_in(monkeypatch):
    from communications.mailer import delivery_recipient

    monkeypatch.setenv("PESAGUARD_EMAIL_RECIPIENT_OVERRIDE", "")
    assert delivery_recipient(" Subscriber@Example.com ") == "subscriber@example.com"

    monkeypatch.setenv("PESAGUARD_EMAIL_RECIPIENT_OVERRIDE", " Test@Example.com ")
    assert delivery_recipient("subscriber@example.com") == "test@example.com"


def test_resend_transport_does_not_expose_provider_error_body(monkeypatch):
    monkeypatch.setenv("PESAGUARD_EMAIL_PROVIDER", "resend")
    monkeypatch.setenv("RESEND_API_KEY", "re_test_api_key")
    monkeypatch.setenv("RESEND_FROM_EMAIL", "status@pesaguard.co.ke")
    response = Mock()
    response.status_code = 401
    response.text = "secret provider diagnostic"
    request = Mock(return_value=response)
    monkeypatch.setattr(resend.requests, "post", request)

    mailer = email_service.EmailService(max_workers=1)
    try:
        success, error = mailer.send_email(
            "subscriber@example.com", "Status", "<p>Test</p>", "Test",
        )
    finally:
        mailer._executor.shutdown(wait=True)

    assert success is False
    assert error == "Resend email submission failed"
    assert "secret provider diagnostic" not in error


def test_resend_requires_explicit_sender_and_api_key(monkeypatch):
    monkeypatch.setenv("PESAGUARD_EMAIL_PROVIDER", "resend")
    monkeypatch.setenv("RESEND_API_KEY", "")
    monkeypatch.setenv("RESEND_FROM_EMAIL", "")
    monkeypatch.setenv("SMTP_FROM_EMAIL", "smtp@example.com")
    mailer = email_service.EmailService(max_workers=1)
    try:
        assert "RESEND_API_KEY and RESEND_FROM_EMAIL" in mailer.configuration_error()
    finally:
        mailer._executor.shutdown(wait=True)
