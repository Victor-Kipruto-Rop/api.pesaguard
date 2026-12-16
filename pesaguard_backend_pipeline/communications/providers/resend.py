from __future__ import annotations

import html
import logging
import os
import re
from email.utils import parseaddr
from typing import Any
from urllib.parse import urlsplit

import requests

try:
    from pesaguard_backend_pipeline.email_branding import ensure_branded_email_html, render_branded_email
except ImportError:
    from email_branding import ensure_branded_email_html, render_branded_email

from ..core.enums import CommunicationChannel
from ..core.exceptions import PermanentCommunicationError, TransientCommunicationError
from ..core.interfaces import NotificationRequest, ProviderMessage
from .base import ProviderAdapter

_EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_SUPPORT_REPLY_TO = "support@pesaguard.co.ke"
_logger = logging.getLogger(__name__)


class ResendEmailProvider(ProviderAdapter):
    """Resend API adapter for durable PesaGuard email notifications."""

    name = "resend"
    supported_channels = frozenset({CommunicationChannel.EMAIL})
    endpoint = "https://api.resend.com/emails"

    def __init__(self, *, api_key: str | None = None, from_email: str | None = None,
                 reply_to: str | None = None, http: Any | None = None, timeout: tuple[int, int] = (3, 15)):
        self.api_key = (api_key if api_key is not None else os.getenv("RESEND_API_KEY", "")).strip()
        self.from_email = (from_email if from_email is not None else os.getenv("RESEND_FROM_EMAIL", "")).strip()
        self.reply_to = _SUPPORT_REPLY_TO
        self.http = http or requests
        self.timeout = timeout
        if not self.api_key.startswith("re_"):
            raise PermanentCommunicationError("Resend API key is not configured", code="PROVIDER_NOT_CONFIGURED")

    def validate_recipient(self, channel: CommunicationChannel, recipient: str) -> str:
        normalized = super().validate_recipient(channel, recipient).strip().lower()
        if len(normalized) > 254 or not _EMAIL_PATTERN.fullmatch(normalized):
            raise PermanentCommunicationError("recipient is not a valid email address", code="INVALID_RECIPIENT")
        return normalized

    def get_email(self, provider_message_id: str) -> dict[str, Any]:
        """Retrieve a sent email by its provider ID using the official Resend API."""
        if not isinstance(provider_message_id, str) or not re.fullmatch(
            r"[A-Za-z0-9-]{1,128}",
            provider_message_id,
        ):
            raise PermanentCommunicationError(
                "provider message ID is invalid",
                code="INVALID_PROVIDER_MESSAGE_ID",
            )
        try:
            response = self.http.get(
                f"https://api.resend.com/emails/{provider_message_id}",
                headers={
                    "Authorization": "Bearer " + self.api_key,
                    "Accept": "application/json",
                },
                timeout=self.timeout,
            )
        except requests.Timeout as exc:
            raise TransientCommunicationError(
                "Resend reconciliation timed out",
                code="PROVIDER_RECONCILIATION_TIMEOUT",
            ) from exc
        except requests.RequestException as exc:
            raise TransientCommunicationError(
                "Resend reconciliation request failed",
                code="PROVIDER_RECONCILIATION_REQUEST_ERROR",
            ) from exc
        if response.status_code == 404:
            return {"found": False, "id": provider_message_id}
        if not 200 <= response.status_code < 300:
            code = "PROVIDER_RECONCILIATION_UNAVAILABLE"
            if response.status_code in {401, 403}:
                code = "PROVIDER_NOT_CONFIGURED"
            elif response.status_code == 429:
                code = "PROVIDER_RATE_LIMITED"
            raise TransientCommunicationError(
                "Resend reconciliation was rejected",
                code=code,
            )
        try:
            body = response.json()
        except ValueError as exc:
            raise TransientCommunicationError(
                "Resend reconciliation returned invalid JSON",
                code="PROVIDER_RECONCILIATION_INVALID_RESPONSE",
            ) from exc
        if not isinstance(body, dict):
            raise TransientCommunicationError(
                "Resend reconciliation returned an invalid response",
                code="PROVIDER_RECONCILIATION_INVALID_RESPONSE",
            )
        return {"found": True, **body}

    @staticmethod
    def _render_html(subject: str, message: str, variables: dict[str, Any]) -> str:
        explicit_html = variables.get("html")
        title = str(variables.get("title") or subject)
        if isinstance(explicit_html, str) and explicit_html.strip():
            return ensure_branded_email_html(explicit_html, title=title, preheader=subject)
        safe_message = html.escape(message).replace("\n", "<br>")
        action_url = variables.get("action_url")
        action = ""
        if isinstance(action_url, str) and len(action_url) <= 2048:
            parsed_action = urlsplit(action_url)
            host = (parsed_action.hostname or "").lower()
            allowed_host = host == "pesaguard.co.ke" or host.endswith(".pesaguard.co.ke")
            if parsed_action.scheme == "https" and allowed_host and not parsed_action.username and not parsed_action.password:
                label = html.escape(str(variables.get("action_label") or "Open PesaGuard"))
                action = (
                    '<p style="margin:28px 0 0"><a href="' + html.escape(action_url, quote=True)
                    + '" style="display:inline-block;background:#16865b;color:#fff;text-decoration:none;'
                    + 'padding:12px 18px;border-radius:8px;font-weight:600">' + label + "</a></p>"
                )
        content = (
            '<div style="font-size:15px;line-height:1.7;color:#405047;">'
            + safe_message + "</div>" + action
        )
        return render_branded_email(title, subject, content)

    def _send(self, request: NotificationRequest) -> ProviderMessage:
        recipient = self.validate_recipient(request.channel, request.recipient)
        variables = dict(request.variables or {})
        subject = str(variables.get("subject") or variables.get("title") or "PesaGuard account notification").strip()
        if not subject or len(subject) > 200:
            raise PermanentCommunicationError("email subject must contain 1 to 200 characters", code="VALIDATION_ERROR")
        message = str(request.message or "")
        if not message.strip() and not variables.get("html"):
            raise PermanentCommunicationError("email message cannot be empty", code="VALIDATION_ERROR")
        idempotency_key = request.idempotency_key
        if not isinstance(idempotency_key, str) or not 1 <= len(idempotency_key) <= 256:
            raise PermanentCommunicationError(
                "email idempotency key must contain 1 to 256 characters",
                code="INVALID_IDEMPOTENCY_KEY",
            )
        configured_sender = str(variables.get("from_email") or self.from_email).strip()
        sender_name, sender_address = parseaddr(configured_sender)
        if (
            not _EMAIL_PATTERN.fullmatch(sender_address)
            or sender_address.rsplit("@", 1)[-1].lower() != "pesaguard.co.ke"
        ):
            raise PermanentCommunicationError(
                "sender must use the pesaguard.co.ke domain",
                code="INVALID_SENDER",
            )
        configured_reply_to = _SUPPORT_REPLY_TO
        _reply_name, reply_address = parseaddr(configured_reply_to)
        if reply_address.lower() != "support@pesaguard.co.ke":
            raise PermanentCommunicationError(
                "reply-to must be support@pesaguard.co.ke",
                code="INVALID_REPLY_TO",
            )
        payload: dict[str, Any] = {
            "from": f"{sender_name} <{sender_address}>" if sender_name else f"PesaGuard <{sender_address}>",
            "to": [recipient],
            "subject": subject,
            "html": self._render_html(subject, message, variables),
            "text": str(variables.get("text") or message),
        }
        payload["reply_to"] = reply_address.lower()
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
        request_headers["Idempotency-Key"] = idempotency_key
        try:
            response = self.http.post(self.endpoint, json=payload, headers=request_headers, timeout=self.timeout)
        except requests.Timeout as exc:
            message = _safe_error_message(str(exc) or "Resend request timed out.")
            _logger.error(
                "Email delivery diagnostic (event=%s, step=resend_primary, provider=resend, "
                "errorCode=PROVIDER_TIMEOUT, errorName=%s, statusCode=None, sender=%s, "
                "recipient=%s, message=%s).",
                variables.get("purpose", "transactional"),
                type(exc).__name__,
                sender_address,
                _mask_recipient(recipient),
                message,
            )
            raise TransientCommunicationError(
                "Resend request timed out; retry uses the same idempotency key",
                code="PROVIDER_TIMEOUT",
                error_name=type(exc).__name__,
                provider_message=message,
            ) from exc
        except requests.RequestException as exc:
            message = _safe_error_message(str(exc) or "Resend network request failed.")
            _logger.error(
                "Email delivery diagnostic (event=%s, step=resend_primary, provider=resend, "
                "errorCode=PROVIDER_REQUEST_ERROR, errorName=%s, statusCode=None, sender=%s, "
                "recipient=%s, message=%s).",
                variables.get("purpose", "transactional"),
                type(exc).__name__,
                sender_address,
                _mask_recipient(recipient),
                message,
            )
            raise TransientCommunicationError(
                "Resend network request failed",
                code="PROVIDER_REQUEST_ERROR",
                error_name=type(exc).__name__,
                provider_message=message,
            ) from exc
        status = int(response.status_code)
        try:
            body = response.json()
        except ValueError:
            body = {}
        details = body if isinstance(body, dict) else {}
        nested_data = details.get("data") if isinstance(details.get("data"), dict) else {}
        provider_id = details.get("id") or nested_data.get("id")
        provider_error = details.get("error")
        if status < 200 or status >= 300:
            error_details = provider_error if isinstance(provider_error, dict) else details
            error_name = str(error_details.get("name") or error_details.get("type") or "ResendError")[:100]
            try:
                provider_status = int(error_details.get("statusCode") or details.get("statusCode") or status)
            except (TypeError, ValueError):
                provider_status = status
            message = _safe_error_message(
                str(error_details.get("message") or "Resend rejected the email.")
            )
            error_code = (
                "PROVIDER_RATE_LIMITED" if provider_status == 429
                else "PROVIDER_UNAVAILABLE" if provider_status >= 500
                else "PROVIDER_NOT_CONFIGURED" if provider_status in {401, 403}
                else "PROVIDER_REJECTED"
            )
            _logger.error(
                "Email delivery diagnostic (event=%s, step=resend_primary, provider=resend, "
                "errorCode=%s, errorName=%s, statusCode=%s, sender=%s, recipient=%s, message=%s).",
                variables.get("purpose", "transactional"),
                error_code,
                error_name,
                provider_status,
                sender_address,
                _mask_recipient(recipient),
                message,
            )
            error = (
                TransientCommunicationError
                if error_code in {"PROVIDER_RATE_LIMITED", "PROVIDER_UNAVAILABLE"}
                else PermanentCommunicationError
            )
            raise error(
                "Resend rejected the email request",
                code=error_code,
                status_code=provider_status,
                error_name=error_name,
                provider_message=message,
            )
        if provider_error and 200 <= status < 300:
            if isinstance(provider_error, dict):
                provider_error_name = str(provider_error.get("name") or provider_error.get("type") or "ResendError")[:100]
                provider_error_message = _safe_error_message(
                    str(provider_error.get("message") or "Resend rejected the email.")
                )
                provider_error_status = provider_error.get("statusCode") or status
            else:
                provider_error_name = "ResendError"
                provider_error_message = _safe_error_message(str(provider_error))
                provider_error_status = status
            try:
                provider_error_status = int(provider_error_status)
            except (TypeError, ValueError):
                provider_error_status = status
            provider_error_code = (
                "PROVIDER_RATE_LIMITED" if provider_error_status == 429
                else "PROVIDER_UNAVAILABLE" if provider_error_status >= 500
                else "PROVIDER_NOT_CONFIGURED" if provider_error_status in {401, 403}
                else "PROVIDER_REJECTED"
            )
            _logger.error(
                "Email delivery diagnostic (event=%s, step=resend_primary, provider=resend, "
                "errorCode=%s, errorName=%s, statusCode=%s, sender=%s, "
                "recipient=%s, message=%s).",
                variables.get("purpose", "transactional"),
                provider_error_code,
                provider_error_name,
                provider_error_status,
                sender_address,
                _mask_recipient(recipient),
                provider_error_message,
            )
            error = (
                TransientCommunicationError
                if provider_error_code in {"PROVIDER_RATE_LIMITED", "PROVIDER_UNAVAILABLE"}
                else PermanentCommunicationError
            )
            raise error(
                "Resend returned an error for the email request",
                code=provider_error_code,
                status_code=provider_error_status,
                error_name=provider_error_name,
                provider_message=provider_error_message,
            )
        if not isinstance(provider_id, str) or not provider_id:
            _logger.error(
                "Email delivery diagnostic (event=%s, step=resend_primary, provider=resend, "
                "errorCode=PROVIDER_RESPONSE_INVALID, errorName=MissingMessageId, statusCode=%s, "
                "sender=%s, recipient=%s, message=%s).",
                variables.get("purpose", "transactional"),
                status,
                sender_address,
                _mask_recipient(recipient),
                "Resend response did not contain a message id.",
            )
            raise TransientCommunicationError(
                "Resend response did not include a message ID",
                code="PROVIDER_RESPONSE_INVALID",
                status_code=status,
                error_name="MissingMessageId",
                provider_message="Resend response did not contain a message id.",
            )
        _logger.info(
            "Resend accepted email (event=%s, sender=%s, recipient=%s, message_id=%s).",
            variables.get("purpose", "transactional"),
            sender_address,
            _mask_recipient(recipient),
            provider_id,
        )
        return ProviderMessage(provider=self.name, provider_message_id=provider_id, status="accepted",
                               raw_response={"id": provider_id, "status": "accepted"})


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
