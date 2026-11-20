from __future__ import annotations

import html
import logging
import os
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from threading import Lock

from .core.enums import CommunicationChannel
from .core.exceptions import CommunicationError
from .core.interfaces import NotificationRequest
from .providers.factory import build_resend_email_provider, build_smtp_email_provider

logger = logging.getLogger("pesaguard.communications.mailer")

class EmailEvent(str, Enum):
    EMAIL_VERIFY = "EMAIL_VERIFY"
    RESEND_OTP = "RESEND_OTP"
    SESSION_STEP_UP_OTP = "SESSION_STEP_UP_OTP"
    PASSWORD_RESET_OTP = "PASSWORD_RESET_OTP"
    LOGIN_2FA_OTP = "LOGIN_2FA_OTP"
    FIRST_TIME_EMAIL_VERIFIED = "FIRST_TIME_EMAIL_VERIFIED"
    ONBOARDING_COMPLETED = "ONBOARDING_COMPLETED"
    NEW_LOGIN_DETECTED = "NEW_LOGIN_DETECTED"
    PASSWORD_CHANGED = "PASSWORD_CHANGED"
    CREDENTIALS_CHANGED = "CREDENTIALS_CHANGED"
    EXCESS_OTP_ATTEMPTS = "EXCESS_OTP_ATTEMPTS"
    ORG_VERIFICATION_STATUS = "ORG_VERIFICATION_STATUS"
    TEAM_INVITE_SENT = "TEAM_INVITE_SENT"
    RECONCILIATION_MISMATCH = "RECONCILIATION_MISMATCH"
    RECONCILIATION_REPORT = "RECONCILIATION_REPORT"
    WEBHOOK_FAILURE = "WEBHOOK_FAILURE"
    BILLING_EVENT = "BILLING_EVENT"
    SYSTEM_ALERT = "SYSTEM_ALERT"


DEFAULT_SENDERS = {
    "otp": (
        "RESEND_FROM_OTP",
        "RESEND_OTP_FROM_EMAIL",
        "PesaGuard Verification <otp@pesaguard.co.ke>",
    ),
    "welcome": (
        "RESEND_FROM_WELCOME",
        "RESEND_WELCOME_FROM_EMAIL",
        "PesaGuard Welcome <welcome@pesaguard.co.ke>",
    ),
    "security": (
        "RESEND_FROM_SECURITY",
        "RESEND_SECURITY_FROM_EMAIL",
        "PesaGuard Security <security@pesaguard.co.ke>",
    ),
    "onboarding": (
        "RESEND_FROM_ONBOARDING",
        "RESEND_ONBOARDING_FROM_EMAIL",
        "PesaGuard Compliance <onboarding@pesaguard.co.ke>",
    ),
    "alerts": (
        "RESEND_FROM_ALERTS",
        "RESEND_ALERTS_FROM_EMAIL",
        "PesaGuard Alerts <alerts@pesaguard.co.ke>",
    ),
    "billing": (
        "RESEND_FROM_BILLING",
        "RESEND_BILLING_FROM_EMAIL",
        "PesaGuard Billing <billing@pesaguard.co.ke>",
    ),
    "support": (
        "RESEND_FROM_SUPPORT",
        "RESEND_SUPPORT_FROM_EMAIL",
        "PesaGuard Support <support@pesaguard.co.ke>",
    ),
}
DEFAULT_REPLY_TO = "support@pesaguard.co.ke"
_AUTH_DELIVERY_EVENTS = {
    EmailEvent.EMAIL_VERIFY.value,
    EmailEvent.RESEND_OTP.value,
    "verification_otp",
    "verification_otp_resend",
}
_LAST_AUTH_DELIVERY_ERRORS: dict[str, dict[str, object] | None] = {
    "resend": None,
    "smtp": None,
}
_AUTH_DELIVERY_ERRORS_LOCK = Lock()

_EVENT_SENDER_TYPES = {
    EmailEvent.EMAIL_VERIFY.value: "otp",
    EmailEvent.RESEND_OTP.value: "otp",
    EmailEvent.SESSION_STEP_UP_OTP.value: "otp",
    EmailEvent.PASSWORD_RESET_OTP.value: "otp",
    EmailEvent.LOGIN_2FA_OTP.value: "otp",
    EmailEvent.FIRST_TIME_EMAIL_VERIFIED.value: "welcome",
    EmailEvent.ONBOARDING_COMPLETED.value: "welcome",
    EmailEvent.NEW_LOGIN_DETECTED.value: "security",
    EmailEvent.PASSWORD_CHANGED.value: "security",
    "password_reset_link": "security",
    EmailEvent.CREDENTIALS_CHANGED.value: "security",
    EmailEvent.EXCESS_OTP_ATTEMPTS.value: "security",
    EmailEvent.ORG_VERIFICATION_STATUS.value: "onboarding",
    EmailEvent.TEAM_INVITE_SENT.value: "onboarding",
    EmailEvent.RECONCILIATION_MISMATCH.value: "alerts",
    EmailEvent.RECONCILIATION_REPORT.value: "alerts",
    EmailEvent.WEBHOOK_FAILURE.value: "alerts",
    EmailEvent.BILLING_EVENT.value: "billing",
    EmailEvent.SYSTEM_ALERT.value: "alerts",
    "verification_otp": "otp",
    "verification_otp_resend": "otp",
    "session_step_up_otp": "otp",
    "password_reset_otp": "otp",
    "login_security_otp": "otp",
    "welcome_onboarding": "welcome",
    "new_login_detected": "security",
    "password_changed": "security",
    "credentials_changed": "security",
    "excess_otp_attempts": "security",
    "org_verification_status": "onboarding",
    "team_invite_sent": "onboarding",
    "reconciliation_mismatch": "alerts",
    "reconciliation_report": "alerts",
    "system_alert": "alerts",
    "discrepancy_alert": "alerts",
    "webhook_failure": "alerts",
    "billing_event": "billing",
}


def reply_to_address() -> str:
    return os.getenv("RESEND_REPLY_TO", DEFAULT_REPLY_TO).strip() or DEFAULT_REPLY_TO


@dataclass(frozen=True)
class MailResult:
    ok: bool
    message_id: str | None = None
    error_code: str | None = None
    retryable: bool = False
    error_reason: str | None = None
    provider: str = "unknown"
    fallback_used: bool = False


def mask_recipient(email: str) -> str:
    local, separator, domain = email.partition("@")
    if not separator:
        return "unknown"
    visible = f"{local[:2]}***{local[-1:]}" if len(local) > 3 else f"{local[:1]}***"
    return f"{visible}@{domain}"


def last_auth_delivery_errors() -> dict[str, dict[str, object] | None]:
    """Return sanitized last provider failures for registration and OTP resend."""
    with _AUTH_DELIVERY_ERRORS_LOCK:
        return {
            provider: dict(record) if record is not None else None
            for provider, record in _LAST_AUTH_DELIVERY_ERRORS.items()
        }


def sender_address(template_type: str | EmailEvent = "system") -> str:
    event_name = template_type.value if isinstance(template_type, EmailEvent) else str(template_type)
    sender_type = _EVENT_SENDER_TYPES.get(event_name) or _EVENT_SENDER_TYPES.get(event_name.lower()) or "support"
    primary_variable, legacy_variable, default = DEFAULT_SENDERS[sender_type]
    primary = os.getenv(primary_variable, "").strip()
    legacy = os.getenv(legacy_variable, "").strip()
    if primary and legacy:
        primary_named = "<" in primary
        legacy_named = "<" in legacy
        if legacy_named and (not primary_named or primary.startswith("PesaGuard <")):
            return legacy
        if primary_named:
            return primary
        return legacy
    return legacy or primary or default


def _layout(title: str, body: str) -> str:
    return (
        '<div style="font-family:Arial,sans-serif;max-width:520px;margin:32px auto;'
        'padding:28px;color:#173a2a;border:1px solid #d5e5dc;border-radius:12px">'
        '<p style="font-size:14px;font-weight:700;color:#166534">PesaGuard</p>'
        f"<h1 style=\"font-size:22px\">{html.escape(title)}</h1>"
        f"{body}"
        '<p style="margin-top:28px;color:#475569;font-size:13px">'
        "If you didn't request this message, you can safely ignore it.</p></div>"
    )


def _send(
    *,
    to: str,
    subject: str,
    text: str,
    markup: str,
    purpose: str | EmailEvent,
    idempotency_key: str,
    from_email: str | None = None,
    reply_to: str | None = None,
    headers: dict[str, str] | None = None,
    tags: list[dict[str, str]] | None = None,
    provider_send: Callable | None = None,
) -> MailResult:
    sender = from_email or sender_address(purpose)
    purpose_name = purpose.value if isinstance(purpose, EmailEvent) else str(purpose)
    if not isinstance(idempotency_key, str) or not 1 <= len(idempotency_key) <= 256:
        return MailResult(
            False,
            error_code="INVALID_IDEMPOTENCY_KEY",
            retryable=False,
            error_reason="Email idempotency keys must contain 1 to 256 characters.",
        )
    request = NotificationRequest(
        tenant_id="system",
        recipient=to,
        message=text,
        channel=CommunicationChannel.EMAIL,
        idempotency_key=idempotency_key,
        variables={
            "subject": subject,
            "html": markup,
            "reply_to": reply_to or reply_to_address(),
            "purpose": purpose_name,
            "from_email": sender,
            **({"headers": headers} if headers else {}),
            **({"tags": tags} if tags else {}),
        },
    )
    resend_error: Exception | None = None
    diagnostic_provider = os.getenv("PESAGUARD_EMAIL_DIAGNOSTIC_PROVIDER", "").strip().lower()
    if diagnostic_provider not in {"", "resend", "smtp"}:
        return MailResult(
            False,
            error_code="INVALID_DIAGNOSTIC_PROVIDER",
            error_reason="PESAGUARD_EMAIL_DIAGNOSTIC_PROVIDER must be resend or smtp.",
        )
    resend_configured = (
        diagnostic_provider != "smtp"
        and (bool(os.getenv("RESEND_API_KEY", "").strip()) or provider_send is not None)
    )
    if diagnostic_provider != "smtp" and not resend_configured:
        resend_error = CommunicationError(
            "Resend API key is not configured",
            code="PROVIDER_NOT_CONFIGURED",
        )
        _log_delivery_failure(
            purpose_name, "resend_primary", "resend", to, resend_error,
            fallback_message="RESEND_API_KEY is not configured.",
        )
    elif diagnostic_provider != "smtp":
        try:
            resend_provider = (
                provider_send
                if provider_send is not None
                else build_resend_email_provider(from_email=sender, reply_to=reply_to or reply_to_address()).send
            )
            result = resend_provider(request)
            message_id = _provider_message_id(result)
            provider_error = getattr(result, "error", None)
            if provider_error or not message_id:
                provider_error_name = "MissingMessageId"
                provider_status = None
                if isinstance(provider_error, dict):
                    provider_error_name = str(
                        provider_error.get("name") or provider_error.get("type") or "ResendError"
                    )[:100]
                    provider_message = str(
                        provider_error.get("message") or "Resend rejected the email."
                    )
                    try:
                        provider_status = int(provider_error.get("statusCode"))
                    except (TypeError, ValueError):
                        provider_status = None
                elif provider_error:
                    provider_error_name = type(provider_error).__name__
                    provider_message = str(provider_error)
                    provider_status = getattr(provider_error, "status_code", None)
                else:
                    provider_message = "Resend response did not include a message id."
                reason = _safe_delivery_error(provider_message)
                error_code = (
                    "PROVIDER_RATE_LIMITED" if provider_status == 429
                    else "PROVIDER_UNAVAILABLE" if provider_status is not None and provider_status >= 500
                    else "PROVIDER_NOT_CONFIGURED" if provider_status in {401, 403}
                    else "PROVIDER_REJECTED" if provider_error
                    else "PROVIDER_RESPONSE_INVALID"
                )
                resend_error = CommunicationError(
                    reason,
                    code=error_code,
                    status_code=provider_status,
                    error_name=provider_error_name,
                    provider_message=reason,
                )
                _log_delivery_failure(purpose_name, "resend_primary", "resend", to, resend_error)
            else:
                logger.info(
                    "Transactional email accepted (event=%s, step=resend_primary, provider=resend, "
                    "sender=%s, recipient=%s, message_id=%s).",
                    purpose_name,
                    sender,
                    mask_recipient(to),
                    message_id,
                )
                return MailResult(True, message_id=message_id, provider="resend")
        except Exception as exc:  # noqa: BLE001 - any Resend exception must trigger logged SMTP failover
            resend_error = exc
            _log_delivery_failure(purpose_name, "resend_primary", "resend", to, exc)

    if diagnostic_provider == "resend":
        failure = resend_error or CommunicationError(
            "Resend failed without a provider error",
            code="PROVIDER_UNAVAILABLE",
        )
        return MailResult(
            False,
            error_code="EMAIL_DELIVERY_FAILED",
            retryable=bool(getattr(failure, "retryable", False)),
            error_reason=_safe_delivery_error(f"Resend {getattr(failure, 'code', 'PROVIDER_UNAVAILABLE')}: {failure}"),
            provider="none",
            fallback_used=False,
        )

    try:
        smtp_provider = build_smtp_email_provider().send
        result = smtp_provider(request)
        message_id = _provider_message_id(result)
        provider_error = getattr(result, "error", None)
        if provider_error or not message_id:
            raise CommunicationError(
                _safe_delivery_error(str(provider_error))
                if provider_error
                else "SMTP response did not include a message id.",
                code="PROVIDER_RESPONSE_INVALID" if not provider_error else "SMTP_DELIVERY_FAILED",
            )
        logger.info(
            "Transactional email accepted (event=%s, step=%s, provider=smtp, "
            "sender=%s, recipient=%s, message_id=%s).",
            purpose_name,
            "smtp_diagnostic" if diagnostic_provider == "smtp" else "smtp_fallback",
            os.getenv("SMTP_FROM_EMAIL", "configured SMTP sender"),
            mask_recipient(to),
            message_id,
        )
        return MailResult(
            True,
            message_id=message_id,
            provider="smtp",
            fallback_used=diagnostic_provider != "smtp",
        )
    except Exception as exc:  # noqa: BLE001 - any SMTP exception must be logged and surfaced as failure
        step = "smtp_diagnostic" if diagnostic_provider == "smtp" else "smtp_fallback"
        _log_delivery_failure(purpose_name, step, "smtp", to, exc)
        if diagnostic_provider == "smtp":
            return MailResult(
                False,
                error_code=getattr(exc, "code", "SMTP_DELIVERY_FAILED"),
                retryable=bool(getattr(exc, "retryable", False)),
                error_reason=_safe_delivery_error(str(exc)),
                provider="none",
                fallback_used=False,
            )
        resend_code = getattr(resend_error, "code", "PROVIDER_UNAVAILABLE")
        smtp_code = getattr(exc, "code", "SMTP_DELIVERY_FAILED")
        resend_reason = _safe_delivery_error(str(resend_error or "Resend unavailable"))
        smtp_reason = _safe_delivery_error(str(exc))
        combined_reason = (
            f"Resend {resend_code}: {resend_reason}; "
            f"SMTP {smtp_code}: {smtp_reason}"
        )
        return MailResult(
            False,
            error_code="EMAIL_DELIVERY_FAILED",
            retryable=bool(getattr(resend_error, "retryable", False) or getattr(exc, "retryable", False)),
            error_reason=_safe_delivery_error(combined_reason),
            provider="none",
            fallback_used=True,
        )


def _provider_message_id(result: object) -> str | None:
    message_id = getattr(result, "provider_message_id", None)
    if not isinstance(message_id, str) or not message_id.strip():
        raw_response = getattr(result, "raw_response", None)
        if isinstance(raw_response, dict):
            message_id = raw_response.get("id")
    return message_id.strip() if isinstance(message_id, str) and message_id.strip() else None


def _log_delivery_failure(
    event: str,
    step: str,
    provider: str,
    recipient: str,
    error: Exception,
    *,
    fallback_message: str | None = None,
) -> None:
    cause = error.__cause__
    error_code = getattr(error, "code", "EMAIL_PROVIDER_EXCEPTION")
    error_name = getattr(error, "error_name", None) or type(cause or error).__name__
    status_code = getattr(error, "status_code", None)
    if status_code is None:
        status_code = getattr(cause, "status_code", None) or getattr(cause, "smtp_code", None)
    message = _safe_delivery_error(
        fallback_message
        or getattr(error, "provider_message", None)
        or str(cause or error)
    )
    masked_recipient = mask_recipient(recipient)
    if event in _AUTH_DELIVERY_EVENTS and provider in _LAST_AUTH_DELIVERY_ERRORS:
        with _AUTH_DELIVERY_ERRORS_LOCK:
            _LAST_AUTH_DELIVERY_ERRORS[provider] = {
                "event": event,
                "step": step,
                "errorCode": error_code,
                "errorName": error_name,
                "statusCode": status_code,
                "recipient": masked_recipient,
                "message": message,
                "occurredAt": datetime.now(UTC).isoformat(),
            }
    logger.error(
        "Email delivery diagnostic (event=%s, step=%s, provider=%s, errorCode=%s, "
        "errorName=%s, statusCode=%s, recipient=%s, message=%s).",
        event,
        step,
        provider,
        error_code,
        error_name,
        status_code,
        masked_recipient,
        message,
    )


def _safe_delivery_error(message: str) -> str:
    safe_message = re.sub(r"\b\d{6}\b", "[redacted]", message)
    safe_message = re.sub(r"(?i)([?&]token=)[^&\s]+", r"\1[redacted]", safe_message)
    safe_message = re.sub(
        r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
        "[redacted recipient]",
        safe_message,
        flags=re.IGNORECASE,
    )
    safe_message = re.sub(r"\bre_[A-Za-z0-9_-]+\b", "[redacted API key]", safe_message)
    for key in ("SMTP_PASSWORD", "RESEND_API_KEY"):
        secret = os.getenv(key, "")
        if secret:
            safe_message = safe_message.replace(secret, "[redacted secret]")
    return re.sub(r"(?i)\bbearer\s+\S+", "Bearer [redacted]", safe_message)[:500]


def send_verification_otp_email(
    *, to: str, code: str, expires_in_minutes: int, user_id: str, otp_window_id: str,
) -> MailResult:
    subject = "Verify your PesaGuard account"
    text = (
        f"Your PesaGuard verification code is {code}. It expires in {expires_in_minutes} minutes. "
        "If you didn't request this code, you can safely ignore this email."
    )
    markup = _layout(
        "Verify your email",
        '<p>Enter this 6-digit code to verify your email address:</p>'
        f'<p style="font-size:32px;font-weight:700;letter-spacing:8px">{html.escape(code)}</p>'
        f"<p>This code expires in {expires_in_minutes} minutes.</p>",
    )
    return _send(
        to=to, subject=subject, text=text, markup=markup, purpose=EmailEvent.EMAIL_VERIFY,
        idempotency_key=f"otp-email-verify-{user_id}-{otp_window_id}",
    )


def send_resend_otp_email(
    *, to: str, code: str, expires_in_minutes: int, user_id: str, otp_window_id: str,
) -> MailResult:
    subject = "Your new PesaGuard verification code"
    text = (
        f"Your new PesaGuard verification code is {code}. It expires in {expires_in_minutes} minutes. "
        "If you didn't request this code, you can safely ignore this email."
    )
    markup = _layout(
        "Your new verification code",
        '<p>Enter this 6-digit code to verify your email address:</p>'
        f'<p style="font-size:32px;font-weight:700;letter-spacing:8px">{html.escape(code)}</p>'
        f"<p>This code expires in {expires_in_minutes} minutes.</p>",
    )
    return _send(
        to=to, subject=subject, text=text, markup=markup, purpose=EmailEvent.RESEND_OTP,
        idempotency_key=f"otp-email-verify-{user_id}-{otp_window_id}",
    )


def send_password_reset_otp_email(
    *, to: str, code: str, expires_in_minutes: int, user_id: str, otp_window_id: str,
) -> MailResult:
    subject = "Reset your PesaGuard password"
    text = f"Use this password reset code within {expires_in_minutes} minutes: {code}"
    markup = _layout(
        "Reset your password",
        f'<p>Use this code to reset your PesaGuard password:</p>'
        f'<p style="font-size:32px;font-weight:700;letter-spacing:8px">{html.escape(code)}</p>'
        f"<p>This code expires in {expires_in_minutes} minutes.</p>",
    )
    return _send(
        to=to, subject=subject, text=text, markup=markup, purpose=EmailEvent.PASSWORD_RESET_OTP,
        idempotency_key=f"otp-password-reset-{user_id}-{otp_window_id}",
    )


def send_password_reset_email(
    *,
    to: str,
    reset_url: str,
    user_id: str,
    reset_id: str,
    expires_in_minutes: int = 15,
) -> MailResult:
    subject = "Reset your PesaGuard password"
    text = (
        "Use the secure link below to reset your PesaGuard password. "
        f"This link expires in {expires_in_minutes} minutes and can be used once.\n\n"
        f"Reset Password: {reset_url}\n\n"
        "If you didn't request this, you can safely ignore this email."
    )
    safe_url = html.escape(reset_url, quote=True)
    markup = (
        '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" '
        'style="margin:0;background-color:#0B0F14;font-family:Arial,sans-serif">'
        '<tr><td align="center" style="padding:32px 16px">'
        '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" '
        'style="width:100%;max-width:560px;border:1px solid #28503B;border-radius:14px;'
        'background-color:#121212;color:#F0F8F3">'
        '<tr><td style="padding:32px 28px">'
        '<p style="margin:0 0 22px;color:#2ECC87;font-size:15px;font-weight:700">PesaGuard</p>'
        '<h1 style="margin:0 0 14px;color:#F0F8F3;font-size:24px;line-height:1.3">'
        "Reset your password</h1>"
        '<p style="margin:0 0 24px;color:#C1D2C7;font-size:15px;line-height:1.6">'
        "We received a request to reset the password for your PesaGuard account.</p>"
        '<table role="presentation" cellspacing="0" cellpadding="0"><tr>'
        '<td align="center" bgcolor="#2ECC87" style="border-radius:8px">'
        f'<a href="{safe_url}" style="display:inline-block;padding:14px 24px;'
        'border-radius:8px;background-color:#2ECC87;color:#061812;font-size:15px;'
        'font-weight:700;text-decoration:none">Reset Password</a>'
        "</td></tr></table>"
        f'<p style="margin:22px 0 0;color:#C1D2C7;font-size:13px;line-height:1.6">'
        f"This link expires in {expires_in_minutes} minutes and can only be used once.</p>"
        '<p style="margin:14px 0 0;color:#C1D2C7;font-size:13px;line-height:1.6">'
        "If you did not request this change, you can safely ignore this email.</p>"
        '<p style="margin:24px 0 0;padding-top:18px;border-top:1px solid #28503B;'
        'color:#C1D2C7;font-size:12px;line-height:1.6">'
        "Button not working? Copy and paste this link into your browser:<br>"
        f'<a href="{safe_url}" style="color:#2ECC87;word-break:break-all">{safe_url}</a>'
        "</p></td></tr></table></td></tr></table>"
    )
    return _send(
        to=to,
        subject=subject,
        text=text,
        markup=markup,
        purpose="password_reset_link",
        idempotency_key=f"password-reset-link/{user_id}/{reset_id}",
        from_email="PesaGuard Security <security@pesaguard.co.ke>",
        reply_to=DEFAULT_REPLY_TO,
    )


def send_login_security_otp_email(
    *, to: str, code: str, ip_address: str, device: str, user_id: str, otp_window_id: str,
    expires_in_minutes: int = 5,
) -> MailResult:
    subject = "Confirm your PesaGuard sign-in"
    text = f"Your sign-in verification code is {code}. It expires in {expires_in_minutes} minutes. Device: {device}. IP: {ip_address}."
    markup = _layout(
        "Confirm your sign-in",
        f'<p>Use this verification code to complete your sign-in:</p>'
        f'<p style="font-size:32px;font-weight:700;letter-spacing:8px">{html.escape(code)}</p>'
        f"<p>This code expires in {expires_in_minutes} minutes.</p>"
        f"<p>This request came from {html.escape(device)} ({html.escape(ip_address)}).</p>",
    )
    return _send(
        to=to, subject=subject, text=text, markup=markup, purpose=EmailEvent.LOGIN_2FA_OTP,
        idempotency_key=f"otp-login-security-{user_id}-{otp_window_id}",
    )


def send_account_notice_email(
    *, to: str, subject: str, text: str, template_type: str, idempotency_key: str,
) -> MailResult:
    return send_transactional_email(
        to=to,
        subject=subject,
        text=text,
        markup=_layout(html.escape(subject), f"<p>{html.escape(text)}</p>"),
        template_type=template_type,
        idempotency_key=idempotency_key,
    )


def send_transactional_email(
    *,
    to: str,
    subject: str,
    text: str,
    markup: str,
    template_type: str,
    idempotency_key: str,
    from_email: str | None = None,
    reply_to: str | None = None,
    headers: dict[str, str] | None = None,
    tags: list[dict[str, str]] | None = None,
) -> MailResult:
    return _send(
        to=to,
        subject=subject,
        text=text,
        markup=markup,
        purpose=template_type,
        idempotency_key=idempotency_key,
        from_email=from_email,
        reply_to=reply_to,
        headers=headers,
        tags=tags,
    )


def send_welcome_onboarding_email(
    *,
    to: str,
    dashboard_url: str,
    user_id: str,
    full_name: str | None = None,
    first_name: str | None = None,
) -> MailResult:
    recipient_name = (full_name or first_name or "").strip() or "there"
    safe_name = html.escape(recipient_name)
    safe_url = html.escape(dashboard_url, quote=True)
    subject = "Welcome to PesaGuard"
    text = f"Welcome to PesaGuard, {recipient_name}. Continue setting up your workspace: {dashboard_url}"
    markup = _layout(
        "Your email is verified",
        f'<p>Hello {safe_name},</p><p>Your PesaGuard account is ready. Continue setting up your workspace.</p>'
        f'<p><a href="{safe_url}" style="color:#166534;font-weight:700">Set up your workspace</a></p>',
    )
    return _send(
        to=to, subject=subject, text=text, markup=markup, purpose=EmailEvent.FIRST_TIME_EMAIL_VERIFIED,
        idempotency_key=f"welcome-email/{user_id}",
    )


def send_new_login_detected_email(
    *,
    to: str,
    user_id: str,
    login_event_id: str,
    ip_address: str,
    country: str,
    device: str,
) -> MailResult:
    subject = "New sign-in detected on your PesaGuard account"
    text = (
        "A new sign-in to your PesaGuard account was detected.\n"
        f"Device: {device}\nIP address: {ip_address}\nLocation: {country}\n\n"
        "If you don't recognize this activity, reset your password and contact PesaGuard support."
    )
    markup = _layout(
        "New sign-in detected",
        '<p>A new sign-in to your PesaGuard account was detected.</p>'
        f"<p><strong>Device:</strong> {html.escape(device)}</p>"
        f"<p><strong>IP address:</strong> {html.escape(ip_address)}</p>"
        f"<p><strong>Location:</strong> {html.escape(country)}</p>"
        '<p>If you don&#39;t recognize this activity, reset your password and contact '
        '<a href="mailto:support@pesaguard.co.ke">PesaGuard support</a>.</p>',
    )
    return _send(
        to=to,
        subject=subject,
        text=text,
        markup=markup,
        purpose=EmailEvent.NEW_LOGIN_DETECTED,
        idempotency_key=f"login-alert/{user_id}/{login_event_id}",
    )


def send_event_email(
    *,
    event: EmailEvent,
    to: str,
    subject: str,
    text: str,
    idempotency_key: str,
    markup: str | None = None,
) -> MailResult:
    """Send an event-specific notification through the centralized Resend adapter."""
    email_markup = markup or _layout(html.escape(subject), f"<p>{html.escape(text)}</p>")
    return _send(
        to=to,
        subject=subject,
        text=text,
        markup=email_markup,
        purpose=event,
        idempotency_key=idempotency_key,
    )


def send_onboarding_completed_email(
    *, to: str, user_id: str, event_id: str, workspace_name: str, dashboard_url: str,
) -> MailResult:
    safe_workspace = html.escape(workspace_name)
    safe_url = html.escape(dashboard_url, quote=True)
    subject = "Your PesaGuard workspace is ready"
    text = f"Your PesaGuard workspace {workspace_name} is ready. Open it: {dashboard_url}"
    markup = _layout(
        "Your workspace is ready",
        f'<p>Your PesaGuard workspace, <strong>{safe_workspace}</strong>, is ready.</p>'
        f'<p><a href="{safe_url}" style="color:#166534;font-weight:700">Open your dashboard</a></p>',
    )
    return _send(
        to=to,
        subject=subject,
        text=text,
        markup=markup,
        purpose=EmailEvent.ONBOARDING_COMPLETED,
        idempotency_key=f"onboarding-completed/{user_id}/{event_id}",
    )


def send_password_changed_email(*, to: str, user_id: str, event_id: str) -> MailResult:
    subject = "Your PesaGuard password was changed"
    text = (
        "Your PesaGuard password was changed. If you did not make this change, "
        "reset your password and contact support@pesaguard.co.ke immediately."
    )
    markup = _layout(
        "Password changed",
        '<p>Your PesaGuard password was changed.</p>'
        '<p>If you did not make this change, reset your password and contact '
        '<a href="mailto:support@pesaguard.co.ke">PesaGuard support</a> immediately.</p>',
    )
    return send_event_email(
        event=EmailEvent.PASSWORD_CHANGED,
        to=to,
        subject=subject,
        text=text,
        markup=markup,
        idempotency_key=f"password-changed/{user_id}/{event_id}",
    )


def send_credentials_changed_email(
    *, to: str, user_id: str, event_id: str, credential_label: str,
) -> MailResult:
    safe_label = html.escape(credential_label)
    subject = "A PesaGuard credential was changed"
    text = (
        f"{credential_label} was created, rotated, or revoked on your PesaGuard account. "
        "If you did not make this change, contact support@pesaguard.co.ke."
    )
    markup = _layout(
        "Credential changed",
        f"<p>{safe_label} was created, rotated, or revoked on your PesaGuard account.</p>"
        '<p>If you did not make this change, contact '
        '<a href="mailto:support@pesaguard.co.ke">PesaGuard support</a>.</p>',
    )
    return send_event_email(
        event=EmailEvent.CREDENTIALS_CHANGED,
        to=to,
        subject=subject,
        text=text,
        markup=markup,
        idempotency_key=f"credentials-changed/{user_id}/{event_id}",
    )


def send_excess_otp_attempts_email(
    *, to: str, user_id: str, challenge_id: str, purpose: str,
) -> MailResult:
    subject = "Too many verification attempts on your PesaGuard account"
    text = (
        f"The maximum number of attempts was reached for a {purpose} code. "
        "Request a new code if this was you. If not, contact support@pesaguard.co.ke."
    )
    markup = _layout(
        "Verification attempts blocked",
        f"<p>The maximum number of attempts was reached for a {html.escape(purpose)} code.</p>"
        '<p>Request a new code if this was you. If not, contact '
        '<a href="mailto:support@pesaguard.co.ke">PesaGuard support</a>.</p>',
    )
    return send_event_email(
        event=EmailEvent.EXCESS_OTP_ATTEMPTS,
        to=to,
        subject=subject,
        text=text,
        markup=markup,
        idempotency_key=f"excess-otp-attempts/{user_id}/{challenge_id}",
    )


def send_org_verification_status_email(
    *,
    to: str,
    organization_id: str,
    event_id: str,
    organization_name: str,
    status: str,
    details: str,
) -> MailResult:
    safe_name = html.escape(organization_name)
    safe_status = html.escape(status)
    safe_details = html.escape(details)
    subject = f"PesaGuard organization verification: {status}"
    text = f"Verification for {organization_name} is {status}. {details}".strip()
    markup = _layout(
        "Organization verification update",
        f"<p>Verification for <strong>{safe_name}</strong> is {safe_status}.</p>"
        f"<p>{safe_details}</p>",
    )
    return send_event_email(
        event=EmailEvent.ORG_VERIFICATION_STATUS,
        to=to,
        subject=subject,
        text=text,
        markup=markup,
        idempotency_key=f"org-verification/{organization_id}/{event_id}",
    )


def send_team_invite_email(
    *,
    to: str,
    invitation_id: str,
    workspace_name: str,
    invited_by: str,
    invite_url: str,
) -> MailResult:
    safe_workspace = html.escape(workspace_name)
    safe_inviter = html.escape(invited_by)
    safe_url = html.escape(invite_url, quote=True)
    subject = f"You're invited to {workspace_name} on PesaGuard"
    text = f"{invited_by} invited you to join {workspace_name} on PesaGuard. Accept: {invite_url}"
    markup = _layout(
        "You've been invited",
        f"<p>{safe_inviter} invited you to join <strong>{safe_workspace}</strong> on PesaGuard.</p>"
        f'<p><a href="{safe_url}" style="color:#166534;font-weight:700">Accept invitation</a></p>',
    )
    return send_event_email(
        event=EmailEvent.TEAM_INVITE_SENT,
        to=to,
        subject=subject,
        text=text,
        markup=markup,
        idempotency_key=f"team-invite/{invitation_id}",
    )


def send_reconciliation_mismatch_email(
    *,
    to: str,
    tenant_id: str,
    event_id: str,
    transaction_reference: str,
    summary: str,
) -> MailResult:
    safe_reference = html.escape(transaction_reference)
    safe_summary = html.escape(summary)
    subject = "PesaGuard reconciliation mismatch detected"
    text = f"A reconciliation mismatch was detected for {transaction_reference}: {summary}"
    markup = _layout(
        "Reconciliation mismatch",
        f"<p>A mismatch was detected for transaction <strong>{safe_reference}</strong>.</p>"
        f"<p>{safe_summary}</p>",
    )
    return send_event_email(
        event=EmailEvent.RECONCILIATION_MISMATCH,
        to=to,
        subject=subject,
        text=text,
        markup=markup,
        idempotency_key=f"reconciliation-mismatch/{tenant_id}/{event_id}",
    )


def send_webhook_failure_email(
    *,
    to: str,
    tenant_id: str,
    event_id: str,
    webhook_id: str,
    attempts: int,
    error_summary: str,
) -> MailResult:
    safe_webhook_id = html.escape(webhook_id)
    safe_error = html.escape(error_summary)
    subject = "PesaGuard webhook delivery failed"
    text = f"Webhook {webhook_id} failed after {attempts} attempts. {error_summary}"
    markup = _layout(
        "Webhook delivery failed",
        f"<p>Webhook <strong>{safe_webhook_id}</strong> failed after {attempts} attempts.</p>"
        f"<p>{safe_error}</p>",
    )
    return send_event_email(
        event=EmailEvent.WEBHOOK_FAILURE,
        to=to,
        subject=subject,
        text=text,
        markup=markup,
        idempotency_key=f"webhook-failure/{tenant_id}/{event_id}",
    )


def send_billing_event_email(
    *,
    to: str,
    tenant_id: str,
    event_id: str,
    event_name: str,
    summary: str,
) -> MailResult:
    safe_event = html.escape(event_name)
    safe_summary = html.escape(summary)
    subject = f"PesaGuard billing update: {event_name}"
    text = f"{event_name}: {summary}"
    markup = _layout("Billing update", f"<p><strong>{safe_event}</strong></p><p>{safe_summary}</p>")
    return send_event_email(
        event=EmailEvent.BILLING_EVENT,
        to=to,
        subject=subject,
        text=text,
        markup=markup,
        idempotency_key=f"billing-event/{tenant_id}/{event_id}",
    )
