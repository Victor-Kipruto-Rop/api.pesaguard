import pytest

from pesaguard_backend_pipeline.communications.core.enums import CommunicationChannel
from pesaguard_backend_pipeline.communications.core.interfaces import NotificationRequest
from pesaguard_backend_pipeline.communications.application.email_service import EmailService
from pesaguard_backend_pipeline.communications.providers.email import (
    EmailProviderConfig,
    EmailProviderFactory,
    EmailProviderRegistry,
)
from pesaguard_backend_pipeline.communications.providers.factory import build_default_provider_for_channel
from pesaguard_backend_pipeline.communications.providers.generic import GenericChannelProvider
from pesaguard_backend_pipeline.communications.providers.resend import ResendEmailProvider
from pesaguard_backend_pipeline.communications.providers.smtp import SMTPEmailProvider
from pesaguard_backend_pipeline.communications.product_routes import _csv_cell


class Gateway:
    def send(self, **kwargs):
        return {"status": "accepted", "id": f"{kwargs['channel']}-1"}


def test_all_non_sms_channel_adapters_use_the_same_contract():
    request_base = {"tenant_id": "tenant-a", "recipient": "recipient", "message": "hello", "idempotency_key": "id-1"}
    for channel in (CommunicationChannel.EMAIL, CommunicationChannel.VOICE, CommunicationChannel.USSD, CommunicationChannel.WHATSAPP):
        provider = GenericChannelProvider(f"gateway-{channel.value}", channel, Gateway())
        result = provider.send(NotificationRequest(channel=channel, **request_base))
        assert result.status == "accepted"
        assert result.provider_message_id == f"{channel.value}-1"


def test_load_style_batch_can_route_many_messages_without_cross_tenant_state():
    provider = GenericChannelProvider("gateway", CommunicationChannel.WHATSAPP, Gateway())
    results = [provider.send(NotificationRequest(tenant_id=f"tenant-{index % 3}", recipient=f"user-{index}", message="hello", channel=CommunicationChannel.WHATSAPP, idempotency_key=f"id-{index}")) for index in range(100)]
    assert len(results) == 100
    assert {result.provider for result in results} == {"gateway"}


def test_email_provider_and_factory_default_to_smtp(monkeypatch):
    monkeypatch.setenv("PESAGUARD_EMAIL_PROVIDER", "smtp")
    factory_provider = build_default_provider_for_channel(CommunicationChannel.EMAIL)
    assert isinstance(factory_provider, SMTPEmailProvider)
    assert factory_provider.name == "smtp"
    assert isinstance(EmailProviderFactory().create(), SMTPEmailProvider)
    assert isinstance(EmailService(None).provider, SMTPEmailProvider)


def test_email_provider_factory_can_select_resend(monkeypatch):
    monkeypatch.setenv("PESAGUARD_EMAIL_PROVIDER", "resend")
    assert isinstance(build_default_provider_for_channel(CommunicationChannel.EMAIL), ResendEmailProvider)
    assert isinstance(EmailProviderFactory().create(), ResendEmailProvider)


def test_email_provider_factory_rejects_unknown_provider():
    class EmailGateway:
        def send_message(self, message):
            return {"message_id": "smtp-99"}

    config = EmailProviderConfig(provider="smtp_email", from_email="noreply@pesaguard.example")
    factory = EmailProviderFactory(gateway_client=EmailGateway(), config=config)
    with pytest.raises(ValueError, match="Unsupported email provider"):
        factory.create()


def test_email_provider_factory_rejects_mock_provider():
    class Gate:
        def send_message(self, message):
            return {"message_id": "mock-sent-1"}

    config = EmailProviderConfig(provider="mock_email", from_email="noreply@pesaguard.example")
    factory = EmailProviderFactory(gateway_client=Gate(), config=config)
    with pytest.raises(ValueError, match="Unsupported email provider"):
        factory.create()


def test_email_provider_registry_exposes_supported_transports(monkeypatch):
    monkeypatch.setenv("PESAGUARD_EMAIL_PROVIDER", "smtp")
    registry = EmailProviderRegistry()
    assert registry.get("RESEND") is ResendEmailProvider
    assert registry.get("SMTP") is SMTPEmailProvider
    assert registry.get("email") is SMTPEmailProvider
    assert registry.names() == ["resend", "smtp"]
    with pytest.raises(ValueError, match="unsupported explicit email provider"):
        registry.get("ses")
    with pytest.raises(ValueError, match="Only the configured SMTP and Resend transports"):
        registry.register("mock", ResendEmailProvider)


def test_email_provider_factory_rejects_other_cloud_providers():
    class EmailGateway:
        def send_message(self, message):
            return {"message_id": "sendgrid-201"}

    for provider_name in ("ses", "sendgrid", "mailgun"):
        with pytest.raises(ValueError, match="Unsupported email provider"):
            EmailProviderFactory(
                gateway_client=EmailGateway(),
                config=EmailProviderConfig(provider=provider_name),
            ).create()


def test_export_sanitizes_formula_cells():
    assert _csv_cell("=HYPERLINK('https://evil.example')").startswith("'=")
    assert _csv_cell("normal") == "normal"
