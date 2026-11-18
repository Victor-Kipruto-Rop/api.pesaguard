from __future__ import annotations

import html
import os
import re
from urllib.parse import urlsplit
from typing import Any

import requests

from ..core.enums import CommunicationChannel
from ..core.exceptions import PermanentCommunicationError, TransientCommunicationError
from ..core.interfaces import NotificationRequest, ProviderMessage
from .base import ProviderAdapter

_EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class ResendEmailProvider(ProviderAdapter):
    """Resend API adapter for durable PesaGuard email notifications."""

    name = "resend"
    supported_channels = frozenset({CommunicationChannel.EMAIL})
    endpoint = "https://api.resend.com/emails"

    def __init__(self, *, api_key: str | None = None, from_email: str | None = None,
                 reply_to: str | None = None, http: Any | None = None, timeout: tuple[int, int] = (3, 15)):
        self.api_key = (api_key if api_key is not None else os.getenv("RESEND_API_KEY", "")).strip()
        self.from_email = (from_email if from_email is not None else os.getenv("RESEND_FROM_EMAIL", "")).strip()
        self.reply_to = (reply_to if reply_to is not None else os.getenv("RESEND_REPLY_TO", "")).strip()
        self.http = http or requests
        self.timeout = timeout
        if not self.api_key:
            raise PermanentCommunicationError("Resend API key is not configured", code="PROVIDER_NOT_CONFIGURED")
        if not self.from_email or not _EMAIL_PATTERN.fullmatch(self.from_email):
            raise PermanentCommunicationError("A verified Resend sender address is required", code="PROVIDER_NOT_CONFIGURED")

    def validate_recipient(self, channel: CommunicationChannel, recipient: str) -> str:
        normalized = super().validate_recipient(channel, recipient).strip().lower()
        if len(normalized) > 254 or not _EMAIL_PATTERN.fullmatch(normalized):
            raise PermanentCommunicationError("recipient is not a valid email address", code="INVALID_RECIPIENT")
        return normalized

    @staticmethod
    def _render_html(subject: str, message: str, variables: dict[str, Any]) -> str:
        explicit_html = variables.get("html")
        if isinstance(explicit_html, str) and explicit_html.strip():
            return explicit_html
        title = html.escape(str(variables.get("title") or subject))
        safe_message = html.escape(message).replace("\n", "<br>")
        action_url = variables.get("action_url")
        action = ""
        if isinstance(action_url, str) and len(action_url) <= 2048:
            try:
                parsed_action = urlsplit(action_url)
                host = (parsed_action.hostname or "").lower()
                has_credentials = bool(parsed_action.username or parsed_action.password)
            except ValueError:
                parsed_action = None
                host = ""
                has_credentials = True

            allowed_host = host == "pesaguard.co.ke" or host.endswith(".pesaguard.co.ke")
            if (
                parsed_action is not None
                and parsed_action.scheme == "https"
                and allowed_host
                and not has_credentials
            ):
                label = html.escape(str(variables.get("action_label") or "Open PesaGuard"))
                action = (
                    '<p style="margin:28px 0 0"><a href="' + html.escape(action_url, quote=True)
                    + '" style="display:inline-block;background:#16865b;color:#fff;text-decoration:none;'
                    + 'padding:12px 18px;border-radius:8px;font-weight:600">' + label + "</a></p>"
                )
        return (
            '<!doctype html><html><body style="margin:0;background:#f4f7f5;font-family:Arial,sans-serif;color:#17231c">'
            '<div style="max-width:600px;margin:32px auto;background:#fff;border:1px solid #e5ece7;'
            'border-radius:12px;overflow:hidden"><div style="padding:22px 28px;border-bottom:1px solid #edf1ee">'
            '<strong style="color:#137a50;font-size:20px">PesaGuard</strong></div>'
            '<main style="padding:28px"><h1 style="font-size:21px;margin:0 0 18px">' + title + "</h1>"
            '<div style="font-size:15px;line-height:1.7;color:#405047">' + safe_message + "</div>" + action
            + '</main><footer style="padding:18px 28px;background:#f8faf8;color:#758078;font-size:12px">'
            'PesaGuard · Secure financial operations</footer></div></body></html>'
        )

    def _send(self, request: NotificationRequest) -> ProviderMessage:
        recipient = self.validate_recipient(request.channel, request.recipient)
        variables = dict(request.variables or {})
        subject = str(variables.get("subject") or variables.get("title") or "PesaGuard account notification").strip()
        if not subject or len(subject) > 200:
            raise PermanentCommunicationError("email subject must contain 1 to 200 characters", code="VALIDATION_ERROR")
        message = str(request.message or "")
        if not message.strip() and not variables.get("html"):
            raise PermanentCommunicationError("email message cannot be empty", code="VALIDATION_ERROR")
        payload: dict[str, Any] = {
            "from": "PesaGuard <" + self.from_email + ">",
            "to": [recipient],
            "subject": subject,
            "html": self._render_html(subject, message, variables),
            "text": str(variables.get("text") or message),
        }
        reply_to = variables.get("reply_to") or self.reply_to
        if isinstance(reply_to, str) and _EMAIL_PATTERN.fullmatch(reply_to.strip()):
            payload["reply_to"] = reply_to.strip().lower()
        tags = variables.get("tags")
        if isinstance(tags, list):
            safe_tags = [
                {"name": str(item["name"])[:256], "value": str(item["value"])[:256]}
                for item in tags[:5]
                if isinstance(item, dict) and item.get("name") and item.get("value")
            ]
            if safe_tags:
                payload["tags"] = safe_tags
        headers = variables.get("headers")
        if isinstance(headers, dict):
            payload["headers"] = {
                str(key)[:128]: str(value)[:512]
                for key, value in list(headers.items())[:10]
                if isinstance(key, str) and isinstance(value, str)
            }

        request_headers = {
            "Authorization": "Bearer " + self.api_key,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if request.idempotency_key:
            request_headers["Idempotency-Key"] = request.idempotency_key[:256]
        try:
            response = self.http.post(self.endpoint, json=payload, headers=request_headers, timeout=self.timeout)
        except requests.Timeout as exc:
            raise TransientCommunicationError("Resend request timed out; retry uses the same idempotency key", code="PROVIDER_TIMEOUT") from exc
        except requests.RequestException as exc:
            raise TransientCommunicationError("Resend network request failed", code="PROVIDER_REQUEST_ERROR") from exc
        status = int(response.status_code)
        if status == 429:
            raise TransientCommunicationError("Resend rate limit reached", code="PROVIDER_RATE_LIMITED")
        if status >= 500:
            raise TransientCommunicationError("Resend service is temporarily unavailable", code="PROVIDER_UNAVAILABLE")
        if status in {401, 403}:
            raise PermanentCommunicationError("Resend credentials or sender permissions were rejected", code="PROVIDER_NOT_CONFIGURED")
        if status < 200 or status >= 300:
            raise PermanentCommunicationError("Resend rejected the email request", code="PROVIDER_REJECTED")
        try:
            body = response.json()
        except ValueError as exc:
            raise TransientCommunicationError("Resend returned an invalid response", code="PROVIDER_UNAVAILABLE") from exc
        provider_id = body.get("id") if isinstance(body, dict) else None
        if not isinstance(provider_id, str) or not provider_id:
            raise TransientCommunicationError("Resend response did not include a message ID", code="PROVIDER_UNAVAILABLE")
        return ProviderMessage(provider=self.name, provider_message_id=provider_id, status="accepted",
                               raw_response={"id": provider_id, "status": "accepted"})
