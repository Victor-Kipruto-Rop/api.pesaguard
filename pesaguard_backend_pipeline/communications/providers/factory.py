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
    """Resolve the configured SMS provider without changing the outbox contract.

    Africa's Talking remains the backwards-compatible default. Set
    PESAGUARD_SMS_PROVIDER=textbee to route SMS through a registered Textbee device.
    """
    selected = (provider or os.getenv("PESAGUARD_SMS_PROVIDER") or os.getenv("SMS_PROVIDER") or "africas_talking").strip().lower()
    if selected in {"textbee", "textbee_dev"}:
        return build_textbee_provider(client)
    if selected in {"africas_talking", "africastalking", "at"}:
        return build_africas_talking_provider(client)
    raise RuntimeError(f"unsupported SMS provider configuration: {selected!r}")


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
        from .smtp import SmtpEmailProvider

        from_email = kwargs.get("from_email") or kwargs.get("sender") or ""
        if client is None or not from_email:
            raise RuntimeError("email provider requires a gateway client and from_email")
        return SmtpEmailProvider(client, from_email=from_email)
    if client is None:
        raise RuntimeError(f"no default provider configured for channel {channel.value!r}; provide a gateway client")
    from .generic import GenericChannelProvider

    return GenericChannelProvider(f"gateway_{channel.value}", channel, client)
