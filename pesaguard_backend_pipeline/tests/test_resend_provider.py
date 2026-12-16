from __future__ import annotations

from unittest.mock import Mock

import pytest

from pesaguard_backend_pipeline.communications.core.enums import CommunicationChannel, CommunicationPriority
from pesaguard_backend_pipeline.communications.core.exceptions import PermanentCommunicationError, TransientCommunicationError
from pesaguard_backend_pipeline.communications.core.interfaces import NotificationRequest
from pesaguard_backend_pipeline.communications.providers.resend import ResendEmailProvider


def request(message="Your reconciliation report is ready.", **variables):
    return NotificationRequest(
        tenant_id="tenant-email-test",
        recipient="Customer@Example.com",
        message=message,
        channel=CommunicationChannel.EMAIL,
        priority=CommunicationPriority.NORMAL,
        idempotency_key="email-event-123",
        template_id="reconciliation.report_ready",
        variables={"subject": "Your PesaGuard report", **variables},
    )


def test_resend_provider_sends_branded_multipart_payload_with_idempotency():
    response = Mock(status_code=200)
    response.json.return_value = {"id": "re_email_123"}
    http = Mock()
    http.post.return_value = response
    provider = ResendEmailProvider(
        api_key="re_test_key",
        from_email="notifications@pesaguard.co.ke",
        reply_to="support@pesaguard.co.ke",
        http=http,
    )

    result = provider.send(request())

    assert result.provider == "resend"
    assert result.provider_message_id == "re_email_123"
    assert result.status == "accepted"
    args, kwargs = http.post.call_args
    assert args[0] == "https://api.resend.com/emails"
    assert kwargs["headers"]["Authorization"] == "Bearer re_test_key"
    assert kwargs["headers"]["Idempotency-Key"] == "email-event-123"
    assert kwargs["json"]["from"] == "PesaGuard <notifications@pesaguard.co.ke>"
    assert kwargs["json"]["to"] == ["customer@example.com"]
    assert kwargs["json"]["reply_to"] == "support@pesaguard.co.ke"
    assert "PesaGuard" in kwargs["json"]["html"]
    assert kwargs["json"]["text"] == "Your reconciliation report is ready."


def test_resend_provider_escapes_untrusted_message_and_rejects_untrusted_action_url():
    response = Mock(status_code=200)
    response.json.return_value = {"id": "re_email_safe"}
    http = Mock()
    http.post.return_value = response
    provider = ResendEmailProvider(api_key="re_test_key", from_email="notifications@pesaguard.co.ke", http=http)

    provider.send(request(message="<script>alert(1)</script>", action_url="https://evil.example/phishing"))
    payload = http.post.call_args.kwargs["json"]
    assert "&lt;script&gt;" in payload["html"]
    assert "<script>" not in payload["html"]
    assert "https://evil.example" not in payload["html"]


def test_resend_provider_uses_transient_errors_for_rate_limits_and_server_failures():
    for status, expected in ((429, "PROVIDER_RATE_LIMITED"), (503, "PROVIDER_UNAVAILABLE")):
        response = Mock(status_code=status)
        http = Mock()
        http.post.return_value = response
        provider = ResendEmailProvider(api_key="re_test_key", from_email="notifications@pesaguard.co.ke", http=http)
        with pytest.raises(TransientCommunicationError) as error:
            provider.send(request())
        assert error.value.code == expected


def test_resend_provider_treats_auth_and_validation_errors_as_permanent():
    for status, expected in ((401, "PROVIDER_NOT_CONFIGURED"), (422, "PROVIDER_REJECTED")):
        response = Mock(status_code=status)
        http = Mock()
        http.post.return_value = response
        provider = ResendEmailProvider(api_key="re_test_key", from_email="notifications@pesaguard.co.ke", http=http)
        with pytest.raises(PermanentCommunicationError) as error:
            provider.send(request())
        assert error.value.code == expected


def test_resend_provider_reconciles_by_provider_message_id():
    response = Mock(status_code=200)
    response.json.return_value = {
        "id": "re-email-lookup",
        "last_event": "delivered",
    }
    http = Mock()
    http.get.return_value = response
    provider = ResendEmailProvider(
        api_key="re_test_key",
        from_email="notifications@pesaguard.co.ke",
        http=http,
    )
    result = provider.get_email("re-email-lookup")
    assert result["found"] is True
    assert result["last_event"] == "delivered"
    assert http.get.call_args.args[0] == "https://api.resend.com/emails/re-email-lookup"
    assert http.get.call_args.kwargs["headers"]["Authorization"] == "Bearer re_test_key"


def test_resend_provider_requires_api_key_and_verified_sender():
    with pytest.raises(PermanentCommunicationError):
        ResendEmailProvider(api_key="", from_email="notifications@pesaguard.co.ke")
    provider = ResendEmailProvider(api_key="re_test_key", from_email="")
    with pytest.raises(PermanentCommunicationError) as error:
        provider.send(request())
    assert error.value.code == "INVALID_SENDER"
