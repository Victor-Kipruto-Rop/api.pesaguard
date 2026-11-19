from __future__ import annotations

import html
import logging
import os
import re
from email.utils import parseaddr
from typing import Any

import requests

from ..core.enums import CommunicationChannel
from ..core.exceptions import PermanentCommunicationError, TransientCommunicationError
from ..core.interfaces import NotificationRequest, ProviderMessage
from .base import ProviderAdapter

_EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_RESEND_API_URL = "https://api.resend.com/emails"
_logger = logging.getLogger(__name__)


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

        api_key = os.getenv("RESEND_API_KEY", "").strip()
        if not api_key.startswith("re_") or len(api_key) < 12:
            raise PermanentCommunicationError(
                "RESEND_API_KEY is missing or malformed",
                code="RESEND_CONFIGURATION_ERROR",
            )
        idempotency_key = request.idempotency_key
        if not isinstance(idempotency_key, str) or not 1 <= len(idempotency_key) <= 256:
            raise PermanentCommunicationError(
                "email idempotency key must contain 1 to 256 characters",
                code="INVALID_IDEMPOTENCY_KEY",
            )

        configured_sender = str(
            variables.get("from_email")
            or os.getenv("RESEND_FROM_EMAIL", "PesaGuard Support <support@pesaguard.co.ke>")
        ).strip()
        _sender_name, sender = parseaddr(configured_sender)
        if (
            not _EMAIL_PATTERN.fullmatch(sender)
            or sender.rsplit("@", 1)[-1].lower() != "pesaguard.co.ke"
        ):
            raise PermanentCommunicationError(
                "sender must use the pesaguard.co.ke domain",
                code="INVALID_SENDER",
            )
        reply_to = str(
            variables.get("reply_to")
            or os.getenv("RESEND_REPLY_TO", "support@pesaguard.co.ke")
        ).strip()
        _reply_name, reply_address = parseaddr(reply_to)
        if reply_address.lower() != "support@pesaguard.co.ke":
            raise PermanentCommunicationError(
                "reply-to must be support@pesaguard.co.ke",
                code="INVALID_REPLY_TO",
            )

        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "Idempotency-Key": idempotency_key,
        }
        payload = {
            "from": configured_sender,
            "to": [recipient],
            "subject": subject,
            "text": request.message,
            "html": markup,
            "reply_to": reply_to,
        }
        try:
            response = requests.post(
                _RESEND_API_URL,
                headers=headers,
                json=payload,
                timeout=(3, 10),
            )
        except requests.RequestException as exc:
            _logger.error(
                "Resend transport failed (event=%s, sender=%s, recipient=%s, error_type=%s).",
                variables.get("purpose", "transactional"),
                sender,
                _mask_recipient(recipient),
                type(exc).__name__,
            )
            raise TransientCommunicationError(
                "Resend connection or delivery failed",
                code="RESEND_TRANSPORT_ERROR",
            ) from exc

        try:
            response_body = response.json()
        except ValueError:
            response_body = {}
        if not 200 <= response.status_code < 300:
            details = response_body if isinstance(response_body, dict) else {}
            error_name = str(details.get("name") or details.get("type") or "ResendError")[:100]
            provider_status = details.get("statusCode") or response.status_code
            message = str(details.get("message") or "Resend rejected the email.")[:500]
            message = _safe_error_message(message)
            _logger.error(
                "Resend rejected email (event=%s, sender=%s, recipient=%s, error_name=%s, status=%s, message=%s).",
                variables.get("purpose", "transactional"),
                sender,
                _mask_recipient(recipient),
                error_name,
                provider_status,
                message,
            )
            error = (
                TransientCommunicationError
                if response.status_code == 429 or response.status_code >= 500
                else PermanentCommunicationError
            )
            raise error(
                f"{error_name} (HTTP {provider_status}): {message}",
                code="RESEND_API_REJECTED",
            )

        provider_message_id = response_body.get("id") if isinstance(response_body, dict) else None
        if not isinstance(provider_message_id, str) or not provider_message_id.strip():
            raise TransientCommunicationError(
                "Resend response did not include a message id",
                code="RESEND_INVALID_RESPONSE",
            )
        _logger.info(
            "Resend accepted email (event=%s, sender=%s, recipient=%s, message_id=%s).",
            variables.get("purpose", "transactional"),
            sender,
            _mask_recipient(recipient),
            provider_message_id,
        )
        return ProviderMessage(
            provider=self.name,
            provider_message_id=provider_message_id,
            status="accepted",
        )


def _mask_recipient(email: str) -> str:
    local, separator, domain = email.partition("@")
    if not separator:
        return "unknown"
    visible = f"{local[:2]}***{local[-1:]}" if len(local) > 3 else f"{local[:1]}***"
    return f"{visible}@{domain}"


def _safe_error_message(message: str) -> str:
    message = re.sub(r"\b\d{6}\b", "[redacted]", message)
    message = re.sub(
        r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
        "[redacted recipient]",
        message,
        flags=re.IGNORECASE,
    )
    message = re.sub(r"\bre_[A-Za-z0-9_-]+\b", "[redacted API key]", message)
    return re.sub(r"(?i)\bbearer\s+\S+", "Bearer [redacted]", message)[:500]
