from __future__ import annotations

import os
import re
from email.utils import parseaddr
from typing import Any

from . import mailer
from .providers.smtp import SMTPEmailProvider, smtp_configuration_error

_SMTP_SETTINGS = (
    "SMTP_HOST",
    "SMTP_PORT",
    "SMTP_USERNAME",
    "SMTP_PASSWORD",
    "SMTP_FROM_EMAIL",
    "SMTP_USE_TLS",
    "SMTP_USE_SSL",
)
_EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def build_mail_config_diagnostics(*, verify_smtp: bool = True) -> dict[str, Any]:
    """Return sanitized runtime mail configuration and recent auth delivery errors."""
    sender = mailer.sender_address(mailer.EmailEvent.EMAIL_VERIFY)
    _display_name, resend_from = parseaddr(sender)
    resend_from = resend_from if _EMAIL_PATTERN.fullmatch(resend_from) else None
    smtp_from = parseaddr(os.getenv("SMTP_FROM_EMAIL", ""))[1].strip().lower()
    smtp_username = os.getenv("SMTP_USERNAME", "").strip().lower()
    smtp_use_ssl = os.getenv("SMTP_USE_SSL", "").strip().lower() in {"1", "true", "yes", "on"}
    smtp_tls_value = os.getenv("SMTP_USE_TLS")
    if smtp_tls_value is None:
        smtp_tls_value = os.getenv("SMTP_STARTTLS", "true")
    smtp_starttls = smtp_tls_value.strip().lower() in {"1", "true", "yes", "on"}
    smtp_settings_loaded = {
        name: bool(os.getenv(name, "").strip())
        for name in _SMTP_SETTINGS
    }
    smtp_settings_loaded["SMTP_USE_TLS"] = (
        os.getenv("SMTP_USE_TLS") is not None
        or os.getenv("SMTP_STARTTLS") is not None
    )
    smtp_error = smtp_configuration_error()
    smtp_verification: dict[str, Any] = {
        "status": "not_configured" if smtp_error else "not_run",
        "configurationError": smtp_error,
    }

    if verify_smtp and smtp_error is None:
        try:
            SMTPEmailProvider().verify()
        except Exception as exc:  # noqa: BLE001 - diagnostics must report verifier failures
            cause = exc.__cause__
            smtp_verification.update({
                "status": "failed",
                "errorCode": getattr(exc, "code", "SMTP_DIAGNOSTIC_FAILED"),
                "errorName": getattr(exc, "error_name", None) or type(cause or exc).__name__,
                "statusCode": getattr(exc, "status_code", None)
                or getattr(cause, "status_code", None)
                or getattr(cause, "smtp_code", None),
                "message": mailer._safe_delivery_error(
                    getattr(exc, "provider_message", None) or str(cause or exc)
                ),
            })
        else:
            smtp_verification["status"] = "passed"

    return {
        "hasResendApiKey": bool(os.getenv("RESEND_API_KEY", "").strip()),
        "resendFrom": resend_from,
        "hasSmtpConfig": smtp_error is None,
        "smtpSettingsLoaded": smtp_settings_loaded,
        "smtpGoogleConfig": {
            "hostIsGmail": os.getenv("SMTP_HOST", "").strip().lower() == "smtp.gmail.com",
            "portIs587": os.getenv("SMTP_PORT", "").strip() == "587",
            "starttlsEnabled": smtp_starttls,
            "sslDisabled": not smtp_use_ssl,
            "fromMatchesUsername": bool(smtp_from) and smtp_from == smtp_username,
            "appPasswordLengthValid": len(os.getenv("SMTP_PASSWORD", "")) == 16,
        },
        "smtpVerification": smtp_verification,
        "lastProviderErrors": mailer.last_auth_delivery_errors(),
    }
