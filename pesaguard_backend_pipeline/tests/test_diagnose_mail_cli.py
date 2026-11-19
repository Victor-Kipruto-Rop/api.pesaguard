from __future__ import annotations

import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest


@pytest.fixture
def cli():
    path = Path(__file__).resolve().parents[2] / "scripts" / "diagnose_mail.py"
    spec = importlib.util.spec_from_file_location("diagnose_mail_cli_under_test", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_diagnostics_require_an_explicit_action(cli):
    with pytest.raises(SystemExit) as error:
        cli.main([])
    assert error.value.code == 2


def test_diagnostics_report_smtp_configuration_without_exposing_values(cli, monkeypatch, capsys):
    monkeypatch.setattr(cli, "load_backend_env", lambda: None)
    monkeypatch.setenv("RESEND_API_KEY", "re_test_private_key")
    monkeypatch.setenv("SMTP_HOST", "smtp.example.test")
    monkeypatch.setenv("SMTP_PORT", "587")
    monkeypatch.setenv("SMTP_USERNAME", "account@gmail.com")
    monkeypatch.setenv("SMTP_PASSWORD", "private-password")
    monkeypatch.setenv("SMTP_FROM_EMAIL", "account@gmail.com")
    monkeypatch.setenv("SMTP_USE_TLS", "true")
    monkeypatch.setenv("SMTP_USE_SSL", "false")

    class SMTP:
        def verify(self):
            return None

    monkeypatch.setattr(cli, "SMTPEmailProvider", SMTP)
    assert cli.main(["--diagnose"]) == 0
    output = capsys.readouterr().out
    assert '"api_key_loaded": true' in output
    assert '"verify_status": "passed"' in output
    assert '"SMTP_USE_TLS": true' in output
    assert "private-password" not in output
    assert "re_test_private_key" not in output
    assert "account@gmail.com" not in output


def test_smtp_diagnostic_failure_is_reported_without_secret(cli, monkeypatch, capsys):
    monkeypatch.setattr(cli, "load_backend_env", lambda: None)
    for key, value in {
        "SMTP_HOST": "smtp.example.test",
        "SMTP_PORT": "587",
        "SMTP_USERNAME": "account@gmail.com",
        "SMTP_PASSWORD": "private-password",
        "SMTP_FROM_EMAIL": "account@gmail.com",
    }.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv("RESEND_API_KEY", "re_test_private_key")

    class SMTP:
        def verify(self):
            raise RuntimeError("private-password rejected")

    monkeypatch.setattr(cli, "SMTPEmailProvider", SMTP)
    assert cli.main(["--diagnose"]) == 1
    output = capsys.readouterr().out
    assert '"verify_status": "failed"' in output
    assert '"error_name": "RuntimeError"' in output
    assert "private-password" not in output
    assert "re_test_private_key" not in output
    assert "account@gmail.com" not in output


def test_live_diagnostic_sends_only_one_fixed_recipient_and_hides_code(cli, monkeypatch, capsys):
    monkeypatch.setattr(cli, "load_backend_env", lambda: None)
    monkeypatch.setattr(
        cli,
        "_smtp_diagnostic",
        lambda verify: {"verify_status": "passed" if verify else "not_run"},
    )
    sent = []

    def send(**kwargs):
        sent.append(kwargs)
        return SimpleNamespace(
            ok=True,
            provider="resend",
            fallback_used=False,
            message_id="resend-message-id",
            error_code=None,
            error_reason=None,
        )

    monkeypatch.setattr(cli.mailer, "send_verification_otp_email", send)
    assert cli.main(["--send-live"]) == 0
    output = capsys.readouterr().out
    assert len(sent) == 1
    assert sent[0]["to"] == "kiprutovictor39@gmail.com"
    assert len(sent[0]["code"]) == 6
    assert sent[0]["otp_window_id"]
    assert "kiprutovictor39@gmail.com" not in output
    assert sent[0]["code"] not in output
    assert '"provider": "resend"' in output
