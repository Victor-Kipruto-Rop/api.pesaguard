from __future__ import annotations

import hashlib
import logging
import os
import re
import smtplib
import ssl
from collections.abc import Iterator
from contextlib import contextmanager
from email.message import EmailMessage
from email.utils import parseaddr
from typing import Any

from ..core.enums import CommunicationChannel
from ..core.exceptions import (
    CommunicationError,
    PermanentCommunicationError,
    TransientCommunicationError,
)
from ..core.interfaces import NotificationRequest, ProviderMessage
from .base import ProviderAdapter

try:
    from pesaguard_backend_pipeline.email_branding import (
        ensure_branded_email_html,
        escape_email_value,
        render_branded_email,
    )
except ImportError:
    from email_branding import ensure_branded_email_html, escape_email_value, render_branded_email

_EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_SUPPORT_REPLY_TO = "support@pesaguard.co.ke"
_logger = logging.getLogger(__name__)


def smtp_configuration_error() -> str | None:
    required = ("SMTP_HOST", "SMTP_PORT", "SMTP_USERNAME", "SMTP_PASSWORD", "SMTP_FROM_EMAIL")
    missing = [name for name in required if not os.getenv(name, "").strip()]
    if missing:
        return "SMTP configuration is missing: " + ", ".join(missing) + "."
    try:
        port = int(os.getenv("SMTP_PORT", ""))
    except ValueError:
        return "SMTP_PORT must be an integer."
    if not 1 <= port <= 65535:
        return "SMTP_PORT must be between 1 and 65535."
    use_ssl = _environment_flag("SMTP_USE_SSL", default=False)
    starttls = _smtp_starttls_enabled()
    local_mailpit = (
        os.getenv("PESAGUARD_ENVIRONMENT", "").strip().lower() == "development"
        and os.getenv("SMTP_HOST", "").strip().lower() == "mailpit"
        and port == 1025
    )
    if not use_ssl and not starttls and not local_mailpit:
        return "SMTP must use SSL or STARTTLS."
    _display_name, sender = parseaddr(os.getenv("SMTP_FROM_EMAIL", "").strip())
    if not _EMAIL_PATTERN.fullmatch(sender):
        return "SMTP_FROM_EMAIL must contain a valid email address."
    try:
        timeout = float(os.getenv("SMTP_TIMEOUT_SECONDS", "10"))
    except ValueError:
        return "SMTP_TIMEOUT_SECONDS must be a positive number."
    if timeout <= 0:
        return "SMTP_TIMEOUT_SECONDS must be a positive number."
    return None


def _environment_flag(name: str, *, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _smtp_starttls_enabled() -> bool:
    if os.getenv("SMTP_USE_TLS") is not None:
        return _environment_flag("SMTP_USE_TLS", default=False)
    return _environment_flag("SMTP_STARTTLS", default=True)


@contextmanager
def _authenticated_smtp() -> Iterator[smtplib.SMTP]:
    host = os.environ["SMTP_HOST"].strip()
    port = int(os.environ["SMTP_PORT"])
    username = os.environ["SMTP_USERNAME"]
    password = os.environ["SMTP_PASSWORD"]
    timeout = float(os.getenv("SMTP_TIMEOUT_SECONDS", "10"))
    use_ssl = _environment_flag("SMTP_USE_SSL", default=False)
    starttls = _smtp_starttls_enabled()
    context = ssl.create_default_context()

    try:
        server_context = (
            smtplib.SMTP_SSL(host, port, timeout=timeout, context=context)
            if use_ssl
            else smtplib.SMTP(host, port, timeout=timeout)
        )
        with server_context as server:
            if not use_ssl and starttls:
                server.ehlo()
                if not server.has_extn("starttls"):
                    raise PermanentCommunicationError(
                        "SMTP server does not support required STARTTLS",
                        code="SMTP_STARTTLS_UNAVAILABLE",
                    )
                server.starttls(context=context)
                server.ehlo()
            server.login(username, password)
            yield server
    except smtplib.SMTPAuthenticationError as exc:
        raise PermanentCommunicationError(
            "SMTP authentication failed",
            code="SMTP_AUTHENTICATION_FAILED",
            status_code=exc.smtp_code,
            error_name=type(exc).__name__,
            provider_message=_safe_smtp_message(str(exc)),
        ) from exc
    except smtplib.SMTPRecipientsRefused as exc:
        raise PermanentCommunicationError(
            "SMTP server refused the recipient",
            code="SMTP_RECIPIENT_REJECTED",
            status_code=_smtp_status_code(exc),
            error_name=type(exc).__name__,
            provider_message=_safe_smtp_message(str(exc)),
        ) from exc
    except smtplib.SMTPResponseException as exc:
        error = (
            PermanentCommunicationError
            if 500 <= int(getattr(exc, "smtp_code", 0)) < 600
            else TransientCommunicationError
        )
        raise error(
            "SMTP server rejected the request",
            code="SMTP_SERVER_REJECTED",
            status_code=exc.smtp_code,
            error_name=type(exc).__name__,
            provider_message=_safe_smtp_message(str(exc)),
        ) from exc
    except (smtplib.SMTPException, OSError, TimeoutError) as exc:
        raise TransientCommunicationError(
            "SMTP connection or delivery failed",
            code="SMTP_DELIVERY_FAILED",
            error_name=type(exc).__name__,
            provider_message=_safe_smtp_message(str(exc)),
        ) from exc


def _safe_smtp_message(message: str) -> str:
    message = re.sub(r"\b\d{6}\b", "[redacted]", message)
    message = re.sub(
        r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
        "[redacted recipient]",
        message,
        flags=re.IGNORECASE,
    )
    for key in ("SMTP_PASSWORD", "RESEND_API_KEY"):
        secret = os.getenv(key, "")
        if secret:
            message = message.replace(secret, "[redacted secret]")
    return re.sub(r"(?i)\bbearer\s+\S+", "Bearer [redacted]", message)[:500]


def _smtp_status_code(exc: Exception) -> int | None:
    status_code = getattr(exc, "smtp_code", None)
    if status_code is None and isinstance(exc, smtplib.SMTPRecipientsRefused):
        refusal = next(iter(exc.recipients.values()), None)
        if isinstance(refusal, tuple) and refusal:
            status_code = refusal[0]
    try:
        return int(status_code) if status_code is not None else None
    except (TypeError, ValueError):
        return None


def _log_smtp_error(request: NotificationRequest | None, step: str, exc: Exception) -> None:
    cause = exc.__cause__
    recipient = "none"
    event = "email_diagnostic"
    if request is not None:
        from ..mailer import mask_recipient

        recipient = mask_recipient(request.recipient)
        event = str((request.variables or {}).get("purpose") or "transactional")
    _logger.error(
        "Email delivery diagnostic (event=%s, step=%s, provider=smtp, errorCode=%s, "
        "errorName=%s, statusCode=%s, recipient=%s, message=%s).",
        event,
        step,
        getattr(exc, "code", "SMTP_DIAGNOSTIC_FAILED"),
        getattr(exc, "error_name", None) or type(cause or exc).__name__,
        getattr(exc, "status_code", None) or _smtp_status_code(cause or exc),
        recipient,
        _safe_smtp_message(getattr(exc, "provider_message", None) or str(cause or exc)),
    )


class SMTPEmailProvider(ProviderAdapter):
    """Authenticated TLS SMTP adapter for PesaGuard transactional email."""

    name = "smtp"
    supported_channels = frozenset({CommunicationChannel.EMAIL})

    def validate_recipient(self, channel: CommunicationChannel, recipient: str) -> str:
        normalized = super().validate_recipient(channel, recipient).lower()
        if not _EMAIL_PATTERN.fullmatch(normalized):
            raise PermanentCommunicationError(
                "recipient is not a valid email address",
                code="INVALID_RECIPIENT",
            )
        return normalized

    def verify(self) -> None:
        """Check configured SMTP connectivity, TLS negotiation, and authentication."""
        configuration_error = smtp_configuration_error()
        if configuration_error:
            raise PermanentCommunicationError(
                configuration_error,
                code="SMTP_CONFIGURATION_ERROR",
            )
        try:
            with _authenticated_smtp() as server:
                status_code, _response = server.noop()
                if int(status_code) != 250:
                    raise TransientCommunicationError(
                        "SMTP server did not accept the verification command",
                        code="SMTP_VERIFY_FAILED",
                    )
        except CommunicationError as exc:
            _log_smtp_error(None, "smtp_verify", exc)
            raise

    def _send(self, request: NotificationRequest) -> ProviderMessage:
        from ..marketing_email import is_marketing_email

        if is_marketing_email(request.channel, request.template_id, request.variables):
            raise PermanentCommunicationError(
                "marketing email cannot use transactional SMTP", code="MARKETING_TRANSPORT_UNSUPPORTED",
            )
        recipient = self.validate_recipient(request.channel, request.recipient)
        configuration_error = smtp_configuration_error()
        if configuration_error:
            raise PermanentCommunicationError(
                configuration_error,
                code="SMTP_CONFIGURATION_ERROR",
            )

        variables: dict[str, Any] = dict(request.variables or {})
        configured_sender = os.getenv("SMTP_FROM_EMAIL", "").strip()
        configured_name = os.getenv("SMTP_FROM_NAME", "").strip()
        sender_value = configured_sender
        display_name, sender = parseaddr(sender_value)
        if not _EMAIL_PATTERN.fullmatch(sender):
            raise PermanentCommunicationError(
                "SMTP sender must contain a valid configured email address",
                code="INVALID_SENDER",
            )
        display_name = display_name or configured_name or "PesaGuard"

        reply_to = _SUPPORT_REPLY_TO
        _reply_name, reply_address = parseaddr(reply_to)
        if reply_address.lower() != _SUPPORT_REPLY_TO:
            raise PermanentCommunicationError(
                "SMTP reply-to must be support@pesaguard.co.ke",
                code="INVALID_REPLY_TO",
            )

        message = EmailMessage()
        message["From"] = f"{display_name} <{sender}>"
        message["To"] = recipient
        subject = str(variables.get("subject") or "PesaGuard notification")
        message["Subject"] = subject
        message["Reply-To"] = _SUPPORT_REPLY_TO
        key = request.idempotency_key or request.notification_id or recipient
        message_id_hash = hashlib.sha256(key.encode("utf-8")).hexdigest()
        message["Message-ID"] = f"<{message_id_hash}@pesaguard.co.ke>"
        message["X-PesaGuard-Event"] = str(variables.get("purpose") or "transactional")
        message.set_content(request.message)
        markup = variables.get("html")
        if isinstance(markup, str) and markup.strip():
            branded_markup = ensure_branded_email_html(markup, title=subject, preheader=subject)
        else:
            safe_message = escape_email_value(request.message).replace("\n", "<br>")
            branded_markup = render_branded_email(subject, subject, f"<p>{safe_message}</p>")
        message.add_alternative(branded_markup, subtype="html")

        try:
            with _authenticated_smtp() as server:
                refused = server.send_message(message)
                if refused:
                    raise PermanentCommunicationError(
                        "SMTP server refused one or more recipients",
                        code="SMTP_RECIPIENT_REJECTED",
                    )
        except CommunicationError as exc:
            _log_smtp_error(request, "smtp_send", exc)
            raise

        return ProviderMessage(
            provider=self.name,
            provider_message_id=f"{message_id_hash}@pesaguard.co.ke",
            status="accepted",
        )
