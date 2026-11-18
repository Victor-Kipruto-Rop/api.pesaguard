from __future__ import annotations

import html
import re
from typing import Any

from ..core.enums import CommunicationChannel
from ..core.exceptions import PermanentCommunicationError, TransientCommunicationError
from ..core.interfaces import NotificationRequest, ProviderMessage
from .base import ProviderAdapter

_EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class ResendEmailProvider(ProviderAdapter):
    """Resend adapter for transactional emails delivered by the communications worker."""

    name = "resend"
    supported_channels = frozenset({CommunicationChannel.EMAIL})

    def validate_recipient(self, channel: CommunicationChannel, recipient: str) -> str:
        normalized = super().validate_recipient(channel, recipient).lower()
        if not _EMAIL_PATTERN.fullmatch(normalized):
            raise PermanentCommunicationError(
                "recipient is not a valid email address",
                code="INVALID_RECIPIENT",
            )
        return normalized

    def _send(self, request: NotificationRequest) -> ProviderMessage:
        recipient = self.validate_recipient(request.channel, request.recipient)
        variables: dict[str, Any] = dict(request.variables or {})
        subject = str(variables.get("subject") or "PesaGuard notification")
        markup = variables.get("html")
        if not isinstance(markup, str):
            markup = f"<p>{html.escape(request.message).replace(chr(10), '<br>')}</p>"

        from public_status import _deliver_email_with_id

        delivered, error, provider_message_id = _deliver_email_with_id(
            recipient,
            subject,
            request.message,
            markup,
            reply_to=variables.get("reply_to"),
            idempotency_key=request.idempotency_key,
            purpose=str(variables.get("purpose") or "transactional"),
        )
        if not delivered:
            raise TransientCommunicationError(
                error or "email delivery failed",
                code="PROVIDER_REQUEST_ERROR",
            )
        return ProviderMessage(
            provider=self.name,
            provider_message_id=provider_message_id,
            status="accepted",
        )
