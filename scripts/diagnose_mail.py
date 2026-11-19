"""Inspect runtime mail configuration and optionally send one explicit test email."""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
import uuid
from email.utils import parseaddr
from pathlib import Path
from typing import Any

BACKEND_ROOT = Path(__file__).resolve().parents[1] / "pesaguard_backend_pipeline"
sys.path.insert(0, str(BACKEND_ROOT))

from communications import mailer
from communications.providers.smtp import SMTPEmailProvider, smtp_configuration_error
from environment import load_backend_env

RECIPIENT = "kiprutovictor39@gmail.com"
SMTP_SETTINGS = (
    "SMTP_HOST",
    "SMTP_PORT",
    "SMTP_USERNAME",
    "SMTP_PASSWORD",
    "SMTP_FROM_NAME",
    "SMTP_FROM_EMAIL",
    "SMTP_USE_TLS",
    "SMTP_USE_SSL",
)
RESEND_SENDER_SETTINGS = (
    "RESEND_FROM_OTP",
    "RESEND_FROM_WELCOME",
    "RESEND_FROM_SECURITY",
    "RESEND_FROM_ONBOARDING",
    "RESEND_FROM_ALERTS",
    "RESEND_FROM_BILLING",
    "RESEND_FROM_SUPPORT",
)


def _smtp_diagnostic(verify: bool) -> dict[str, Any]:
    loaded = {name: bool(os.getenv(name, "").strip()) for name in SMTP_SETTINGS}
    loaded["SMTP_USE_TLS"] = os.getenv("SMTP_USE_TLS") is not None or os.getenv("SMTP_STARTTLS") is not None
    config_error = smtp_configuration_error()
    result: dict[str, Any] = {
        "settings_loaded": loaded,
        "configured": config_error is None,
        "configuration_error": config_error,
        "verify_status": "not_run",
    }
    if verify and config_error is None:
        try:
            SMTPEmailProvider().verify()
        except Exception as exc:  # noqa: BLE001 - diagnostics must report all verifier failures
            cause = exc.__cause__
            result.update({
                "verify_status": "failed",
                "error_code": getattr(exc, "code", "SMTP_DIAGNOSTIC_FAILED"),
                "error_name": type(cause or exc).__name__,
                "status_code": getattr(exc, "status_code", None)
                or getattr(cause, "status_code", None)
                or getattr(cause, "smtp_code", None),
                "message": mailer._safe_delivery_error(str(cause or exc)),
            })
        else:
            result["verify_status"] = "passed"
    elif verify:
        result["verify_status"] = "not_configured"
    return result


def _resend_diagnostic() -> dict[str, Any]:
    from_address = (
        os.getenv("RESEND_FROM_OTP", "").strip()
        or os.getenv("RESEND_OTP_FROM_EMAIL", "").strip()
    )
    _name, address = parseaddr(from_address)
    verified_domains = {
        domain.strip().lower()
        for domain in os.getenv("RESEND_VERIFIED_DOMAINS", "").split(",")
        if domain.strip()
    }
    return {
        "api_key_loaded": bool(os.getenv("RESEND_API_KEY", "").strip()),
        "base_sender_env_loaded": bool(os.getenv("RESEND_FROM_EMAIL", "").strip()),
        "otp_sender_configured": bool(address),
        "sender_env_loaded": {
            name: bool(os.getenv(name, "").strip()) for name in RESEND_SENDER_SETTINGS
        },
        "legacy_otp_sender_env_loaded": bool(os.getenv("RESEND_OTP_FROM_EMAIL", "").strip()),
        "verified_domains_env_loaded": bool(verified_domains),
        "pesaguard_domain_setting_listed": "pesaguard.co.ke" in verified_domains,
        "reply_to_configured": bool(os.getenv("RESEND_REPLY_TO", "").strip()),
        "provider_api_check": "not_performed",
    }


def _send_live_test(run_id: str) -> dict[str, Any]:
    code = f"{secrets.randbelow(900_000) + 100_000:06d}"
    result = mailer.send_verification_otp_email(
        to=RECIPIENT,
        code=code,
        expires_in_minutes=5,
        user_id="mail-diagnostic",
        otp_window_id=run_id,
    )
    return {
        "recipient": mailer.mask_recipient(RECIPIENT),
        "delivery_status": "SENT" if result.ok else "FAILED",
        "provider": result.provider,
        "fallback_used": result.fallback_used,
        "message_id": result.message_id,
        "error_code": result.error_code,
        "failure_reason": result.error_reason,
        "otp_printed": False,
        "note": "The test code is not linked to a PesaGuard account.",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument(
        "--diagnose",
        action="store_true",
        help="Inspect env configuration and actively verify SMTP connectivity/authentication.",
    )
    action.add_argument(
        "--send-live",
        action="store_true",
        help=f"Run diagnostics and send one test verification email to {RECIPIENT}.",
    )
    args = parser.parse_args(argv)

    try:
        load_backend_env()
    except RuntimeError as exc:
        print(json.dumps({"runtime_error": str(exc)}, indent=2))
        return 2

    report: dict[str, Any] = {
        "runtime_environment": os.getenv("PESAGUARD_ENVIRONMENT")
        or os.getenv("PESAGUARD_ENV")
        or os.getenv("ENVIRONMENT")
        or os.getenv("FLASK_ENV")
        or "development",
        "configured_email_provider": os.getenv("PESAGUARD_EMAIL_PROVIDER", "smtp").strip().lower(),
        "auth_delivery_order": "resend_then_smtp",
        "resend": _resend_diagnostic(),
        "smtp": _smtp_diagnostic(verify=True),
    }
    if args.send_live:
        report["live_test"] = _send_live_test(uuid.uuid4().hex)

    print(json.dumps(report, indent=2, sort_keys=True))
    if args.send_live and report["live_test"]["delivery_status"] != "SENT":
        return 1
    if report["smtp"]["verify_status"] == "failed":
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
