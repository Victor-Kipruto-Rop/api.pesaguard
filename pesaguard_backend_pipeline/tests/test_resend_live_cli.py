"""Offline tests for the explicitly authorized, fixed-recipient Resend runner."""

import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest


@pytest.fixture
def cli():
    path = Path(__file__).resolve().parents[2] / "scripts" / "verify_resend_live.py"
    spec = importlib.util.spec_from_file_location("resend_live_cli_under_test", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_live_sends_require_explicit_flag(cli):
    with pytest.raises(SystemExit) as error:
        cli.main([])
    assert error.value.code == 2


def test_missing_api_key_stops_before_any_send(cli, monkeypatch):
    monkeypatch.setattr(cli, "load_backend_env", lambda: None)
    monkeypatch.delenv("RESEND_API_KEY", raising=False)
    with pytest.raises(SystemExit) as error:
        cli.main(["--send-live"])
    assert error.value.code == 2


def test_smtp_runner_requires_configuration_before_sending(cli, monkeypatch):
    monkeypatch.setattr(cli, "load_backend_env", lambda: None)
    monkeypatch.setattr(
        cli,
        "_send_test_messages",
        lambda _run_id: pytest.fail("SMTP sends must not start without configuration"),
    )
    for key in ("SMTP_HOST", "SMTP_PORT", "SMTP_USERNAME", "SMTP_PASSWORD"):
        monkeypatch.delenv(key, raising=False)

    with pytest.raises(SystemExit) as error:
        cli.main(["--provider", "smtp", "--send-live"])

    assert error.value.code == 2


def test_smtp_runner_selects_provider_and_reports_all_test_results(cli, monkeypatch, capsys):
    monkeypatch.setattr(cli, "load_backend_env", lambda: None)
    monkeypatch.setenv("SMTP_HOST", "smtp.example.test")
    monkeypatch.setenv("SMTP_PORT", "587")
    monkeypatch.setenv("SMTP_USERNAME", "test-user")
    monkeypatch.setenv("SMTP_PASSWORD", "test-password")
    monkeypatch.setenv("SMTP_FROM_EMAIL", "test-user@example.test")
    monkeypatch.setattr(
        cli,
        "_send_test_messages",
        lambda _run_id: [
            ("EMAIL_VERIFY", "PesaGuard Verification <otp@pesaguard.co.ke>", SimpleNamespace(
                ok=True,
                message_id="smtp-message-id",
                error_code=None,
                error_reason=None,
            ))
        ],
    )

    assert cli.main(["--provider", "smtp", "--send-live"]) == 0

    output = capsys.readouterr().out
    assert cli.os.environ["PESAGUARD_EMAIL_PROVIDER"] == "smtp"
    assert cli.os.environ["PESAGUARD_EMAIL_DIAGNOSTIC_PROVIDER"] == "smtp"
    assert "SMTP live delivery report for kiprutovictor39@gmail.com" in output
    assert "PASS messageId=smtp-message-id" in output
    assert "Summary: 1/1 delivered." in output


def test_live_runner_targets_fixed_inbox_and_reports_all_email_events(cli, monkeypatch, capsys):
    monkeypatch.setattr(cli, "load_backend_env", lambda: None)
    monkeypatch.setenv("RESEND_API_KEY", "re_test_key_for_offline_runner")
    sent = []

    def accepted(event_name):
        def send(**kwargs):
            sent.append((event_name, kwargs))
            return SimpleNamespace(
                ok=True,
                message_id=f"message-{event_name}",
                error_code=None,
                error_reason=None,
            )
        return send

    for function_name in (
        "send_verification_otp_email",
        "send_resend_otp_email",
        "send_event_email",
        "send_password_reset_otp_email",
        "send_login_security_otp_email",
        "send_welcome_onboarding_email",
        "send_onboarding_completed_email",
        "send_new_login_detected_email",
        "send_password_changed_email",
        "send_credentials_changed_email",
        "send_excess_otp_attempts_email",
        "send_org_verification_status_email",
        "send_team_invite_email",
        "send_reconciliation_mismatch_email",
        "send_transactional_email",
        "send_webhook_failure_email",
        "send_billing_event_email",
        "send_account_notice_email",
    ):
        monkeypatch.setattr(cli.mailer, function_name, accepted(function_name))

    assert cli.main(["--send-live"]) == 0
    output = capsys.readouterr().out
    assert len(sent) == 21
    assert {kwargs["to"] for _event, kwargs in sent} == {"kiprutovictor39@gmail.com"}
    for event_name in (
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
    ):
        assert event_name in output
    assert "Summary: 21/21 delivered." in output
