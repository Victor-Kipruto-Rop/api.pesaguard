#!/usr/bin/env python3
"""Send explicitly authorized delivery tests for every PesaGuard email event."""

from __future__ import annotations

import argparse
import os
import secrets
import sys
import uuid
from email.utils import parseaddr
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1] / "pesaguard_backend_pipeline"
sys.path.insert(0, str(BACKEND_ROOT))

from communications import mailer
from environment import load_backend_env

RECIPIENT = "linuxkipruto@gmail.com"
EMAIL_TEST_EVENTS = (
    "EMAIL_VERIFY",
    "RESEND_OTP",
    "SESSION_STEP_UP_OTP",
    "PASSWORD_RESET_OTP",
    "LOGIN_2FA_OTP",
    "FIRST_TIME_EMAIL_VERIFIED",
    "ONBOARDING_COMPLETED",
    "NEW_LOGIN_DETECTED",
    "PASSWORD_CHANGED",
    "CREDENTIALS_CHANGED",
    "EXCESS_OTP_ATTEMPTS",
    "ORG_VERIFICATION_STATUS",
    "TEAM_INVITE_SENT",
    "RECONCILIATION_MISMATCH",
    "RECONCILIATION_REPORT",
    "WEBHOOK_FAILURE",
    "BILLING_EVENT",
    "SYSTEM_ALERT",
    "ACCOUNT_NOTICE",
    "PASSWORD_EXPIRATION",
    "DISCREPANCY_ALERT",
)


def _send_test_messages(
    run_id: str,
    *,
    start_at: str | None = None,
    end_at: str | None = None,
) -> list[tuple[str, str, mailer.MailResult]]:
    code = f"{secrets.randbelow(900_000) + 100_000:06d}"
    user_id = f"live-test-{run_id}"
    test_text = "TEST ONLY: this message verifies PesaGuard email delivery. No action is required."
    tests = [
        (
            "EMAIL_VERIFY",
            lambda: mailer.send_verification_otp_email(
                to=RECIPIENT,
                code=code,
                expires_in_minutes=5,
                user_id=user_id,
                otp_window_id=run_id,
            ),
        ),
        (
            "RESEND_OTP",
            lambda: mailer.send_resend_otp_email(
                to=RECIPIENT,
                code=code,
                expires_in_minutes=5,
                user_id=user_id,
                otp_window_id=f"resend-{run_id}",
            ),
        ),
        (
            "SESSION_STEP_UP_OTP",
            lambda: mailer.send_event_email(
                event=mailer.EmailEvent.SESSION_STEP_UP_OTP,
                to=RECIPIENT,
                subject="[TEST] PesaGuard session step-up code",
                text=f"{test_text} Sample code: {code}",
                idempotency_key=f"live-test/session-step-up/{run_id}",
            ),
        ),
        (
            "PASSWORD_RESET_OTP",
            lambda: mailer.send_password_reset_otp_email(
                to=RECIPIENT,
                code=code,
                expires_in_minutes=5,
                user_id=user_id,
                otp_window_id=f"password-reset-{run_id}",
            ),
        ),
        (
            "LOGIN_2FA_OTP",
            lambda: mailer.send_login_security_otp_email(
                to=RECIPIENT,
                code=code,
                ip_address="203.0.113.10",
                device="PesaGuard test runner",
                user_id=user_id,
                otp_window_id=f"login-2fa-{run_id}",
            ),
        ),
        (
            "FIRST_TIME_EMAIL_VERIFIED",
            lambda: mailer.send_welcome_onboarding_email(
                to=RECIPIENT,
                full_name="PesaGuard Email Integration Test",
                dashboard_url="https://app.pesaguard.co.ke/onboarding",
                user_id=user_id,
            ),
        ),
        (
            "ONBOARDING_COMPLETED",
            lambda: mailer.send_onboarding_completed_email(
                to=RECIPIENT,
                user_id=user_id,
                event_id=run_id,
                workspace_name="PesaGuard Test Workspace",
                dashboard_url="https://app.pesaguard.co.ke",
            ),
        ),
        (
            "NEW_LOGIN_DETECTED",
            lambda: mailer.send_new_login_detected_email(
                to=RECIPIENT,
                user_id=user_id,
                login_event_id=run_id,
                ip_address="203.0.113.10",
                country="TEST",
                device="PesaGuard test runner",
            ),
        ),
        (
            "PASSWORD_CHANGED",
            lambda: mailer.send_password_changed_email(
                to=RECIPIENT,
                user_id=user_id,
                event_id=run_id,
            ),
        ),
        (
            "CREDENTIALS_CHANGED",
            lambda: mailer.send_credentials_changed_email(
                to=RECIPIENT,
                user_id=user_id,
                event_id=run_id,
                credential_label="Test API credential",
            ),
        ),
        (
            "EXCESS_OTP_ATTEMPTS",
            lambda: mailer.send_excess_otp_attempts_email(
                to=RECIPIENT,
                user_id=user_id,
                challenge_id=run_id,
                purpose="test verification",
            ),
        ),
        (
            "ORG_VERIFICATION_STATUS",
            lambda: mailer.send_org_verification_status_email(
                to=RECIPIENT,
                organization_id=f"live-test-{run_id}",
                event_id=run_id,
                organization_name="PesaGuard Test Organization",
                status="REVIEW_REQUIRED",
                details=test_text,
            ),
        ),
        (
            "TEAM_INVITE_SENT",
            lambda: mailer.send_team_invite_email(
                to=RECIPIENT,
                invitation_id=run_id,
                workspace_name="PesaGuard Test Workspace",
                invited_by="PesaGuard test runner",
                invite_url=(
                    "https://app.pesaguard.co.ke/accept-invite"
                    "?token=TEST_ONLY_00000000000000000000000000000000"
                ),
            ),
        ),
        (
            "RECONCILIATION_MISMATCH",
            lambda: mailer.send_reconciliation_mismatch_email(
                to=RECIPIENT,
                tenant_id="live-test",
                event_id=run_id,
                transaction_reference=f"test-{run_id}",
                summary=test_text,
            ),
        ),
        (
            "RECONCILIATION_REPORT",
            lambda: mailer.send_transactional_email(
                to=RECIPIENT,
                subject="[TEST] PesaGuard reconciliation report",
                text=test_text,
                markup=f"<p>{test_text}</p>",
                template_type=mailer.EmailEvent.RECONCILIATION_REPORT.value,
                idempotency_key=f"live-test/reconciliation-report/{run_id}",
            ),
        ),
        (
            "WEBHOOK_FAILURE",
            lambda: mailer.send_webhook_failure_email(
                to=RECIPIENT,
                tenant_id="live-test",
                event_id=run_id,
                webhook_id=f"test-{run_id}",
                attempts=3,
                error_summary=test_text,
            ),
        ),
        (
            "BILLING_EVENT",
            lambda: mailer.send_billing_event_email(
                to=RECIPIENT,
                tenant_id="live-test",
                event_id=run_id,
                event_name="PesaGuard test billing event",
                summary=test_text,
            ),
        ),
        (
            "SYSTEM_ALERT",
            lambda: mailer.send_transactional_email(
                to=RECIPIENT,
                subject="[TEST] PesaGuard system alert",
                text=test_text,
                markup=f"<p>{test_text}</p>",
                template_type=mailer.EmailEvent.SYSTEM_ALERT.value,
                idempotency_key=f"live-test/system-alert/{run_id}",
            ),
        ),
        (
            "ACCOUNT_NOTICE",
            lambda: mailer.send_account_notice_email(
                to=RECIPIENT,
                subject="[TEST] PesaGuard account notice",
                text=test_text,
                template_type="account_notice",
                idempotency_key=f"live-test/account-notice/{run_id}",
            ),
        ),
        (
            "PASSWORD_EXPIRATION",
            lambda: mailer.send_account_notice_email(
                to=RECIPIENT,
                subject="[TEST] PesaGuard password-expiration notice",
                text=test_text,
                template_type="password_expiration",
                idempotency_key=f"live-test/password-expiration/{run_id}",
            ),
        ),
        (
            "DISCREPANCY_ALERT",
            lambda: mailer.send_transactional_email(
                to=RECIPIENT,
                subject="[TEST] PesaGuard discrepancy alert",
                text=test_text,
                markup=f"<p>{test_text}</p>",
                template_type="discrepancy_alert",
                idempotency_key=f"live-test/discrepancy-alert/{run_id}",
            ),
        ),
    ]

    if tuple(event for event, _send in tests) != EMAIL_TEST_EVENTS:
        raise RuntimeError("Email test event order does not match the resume choices.")
    if start_at is not None:
        start_index = EMAIL_TEST_EVENTS.index(start_at)
    else:
        start_index = 0
    if end_at is not None:
        end_index = EMAIL_TEST_EVENTS.index(end_at)
    else:
        end_index = len(EMAIL_TEST_EVENTS) - 1
    if start_index > end_index:
        raise ValueError("--start-at must not come after --end-at.")
    tests = tests[start_index : end_index + 1]

    results = []
    for event, send in tests:
        sender_type = event
        if event == "ACCOUNT_NOTICE" or event == "PASSWORD_EXPIRATION":
            sender_type = "support"
        elif event == "DISCREPANCY_ALERT":
            sender_type = "discrepancy_alert"
        results.append((event, mailer.sender_address(sender_type), send()))
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--provider",
        choices=("smtp", "resend"),
        default="resend",
        help="Email transport to test (default: resend).",
    )
    parser.add_argument(
        "--send-live",
        action="store_true",
        help="Authorize sending all email-event tests to the fixed PesaGuard test inbox.",
    )
    parser.add_argument(
        "--start-at",
        choices=EMAIL_TEST_EVENTS,
        help="Resume at this event without replaying earlier test messages.",
    )
    parser.add_argument(
        "--end-at",
        choices=EMAIL_TEST_EVENTS,
        help="Stop after this event, inclusive.",
    )
    args = parser.parse_args(argv)
    if not args.send_live:
        parser.error("Live sends are disabled by default; pass --send-live to authorize.")
    if (
        args.start_at is not None
        and args.end_at is not None
        and EMAIL_TEST_EVENTS.index(args.start_at) > EMAIL_TEST_EVENTS.index(args.end_at)
    ):
        parser.error("--start-at must not come after --end-at.")

    load_backend_env()
    os.environ["PESAGUARD_EMAIL_PROVIDER"] = args.provider
    os.environ["PESAGUARD_EMAIL_DIAGNOSTIC_PROVIDER"] = args.provider
    if args.provider == "smtp":
        from communications.providers.smtp import smtp_configuration_error

        configuration_error = smtp_configuration_error()
        if configuration_error:
            parser.error(f"{configuration_error} No messages were sent.")
    elif not os.getenv("RESEND_API_KEY", "").strip():
        parser.error("RESEND_API_KEY is not configured; no messages were sent.")

    run_id = uuid.uuid4().hex
    results = _send_test_messages(run_id, start_at=args.start_at, end_at=args.end_at)
    print(f"{args.provider.upper()} live delivery report for {RECIPIENT}")
    print(f"{'EVENT':32} {'SENDER':54} RESULT")
    failures = 0
    for event, sender, result in results:
        sender_email = parseaddr(sender)[1] or sender
        if result.ok:
            outcome = f"PASS providerAccepted messageId={result.message_id}"
        else:
            failures += 1
            outcome = f"FAIL {result.error_code or 'DELIVERY_FAILED'}"
        print(f"{event:32} {sender_email:54} {outcome}")
    print(f"Summary: {len(results) - failures}/{len(results)} accepted by provider.")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
