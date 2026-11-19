from __future__ import annotations

import os
from typing import Any

from ..core.enums import CommunicationChannel
from .africas_talking import AfricasTalkingProvider


def build_africas_talking_provider(client: Any | None = None) -> AfricasTalkingProvider:
    if client is None:
        from ..africas_talking import AfricasTalkingClient

        client = AfricasTalkingClient()
    return AfricasTalkingProvider(client)


def build_textbee_provider(client: Any | None = None):
    from .textbee import TextbeeProvider

    return TextbeeProvider(http=client) if client is not None else TextbeeProvider()


def build_sms_provider(client: Any | None = None, provider: str | None = None):
    """Resolve the configured SMS provider without changing the outbox contract."""
    selected = (
        provider
        or os.getenv("PESAGUARD_SMS_PROVIDER")
        or os.getenv("SMS_PROVIDER")
        or "africas_talking"
    ).strip().lower()
    if selected in {"textbee", "textbee_dev"}:
        return build_textbee_provider(client)
    if selected in {"africas_talking", "africastalking", "at"}:
        return build_africas_talking_provider(client)
    raise RuntimeError(f"unsupported SMS provider configuration: {selected!r}")


def build_resend_email_provider(
    client: Any | None = None,
    *,
    from_email: str | None = None,
    reply_to: str | None = None,
):
    from .resend import ResendEmailProvider

    return ResendEmailProvider(
        http=client,
        from_email=from_email,
        reply_to=reply_to,
    )


def build_smtp_email_provider():
    from .smtp import SMTPEmailProvider

    return SMTPEmailProvider()


def configured_email_provider_name() -> str:
    return os.getenv("PESAGUARD_EMAIL_PROVIDER", "smtp").strip().lower() or "smtp"


def build_default_provider_for_channel(
    channel: CommunicationChannel,
    client: Any | None = None,
    **kwargs: Any,
):
    """Build the configured provider adapter for a communication channel."""
    if channel is CommunicationChannel.SMS:
        return build_sms_provider(client, provider=kwargs.get("provider"))
    if channel is CommunicationChannel.PUSH:
        from .firebase_messaging import FirebaseMessagingProvider

        return FirebaseMessagingProvider()
    if channel is CommunicationChannel.EMAIL:
        provider = str(kwargs.get("provider") or configured_email_provider_name()).strip().lower()
        if provider == "smtp":
            return build_smtp_email_provider()
        if provider == "resend":
            return build_resend_email_provider(client)
        raise ValueError(f"unsupported email provider: {provider}")
    if client is None:
        raise RuntimeError(f"no default provider configured for channel {channel.value!r}; provide a gateway client")
    from .generic import GenericChannelProvider

    return GenericChannelProvider(f"gateway_{channel.value}", channel, client)
