from __future__ import annotations

from communications import diagnostics


def _configure_mail_env(monkeypatch):
    for name, value in {
        "RESEND_API_KEY": "re_private_key",
        "RESEND_FROM_OTP": "PesaGuard Verification <otp@pesaguard.co.ke>",
        "SMTP_HOST": "smtp.gmail.com",
        "SMTP_PORT": "587",
        "SMTP_USERNAME": "account@gmail.com",
        "SMTP_PASSWORD": "smtp-private-password",
        "SMTP_FROM_EMAIL": "account@gmail.com",
        "SMTP_USE_TLS": "true",
        "SMTP_USE_SSL": "false",
    }.items():
        monkeypatch.setenv(name, value)


def test_mail_config_report_is_sanitized_and_includes_provider_errors(monkeypatch):
    _configure_mail_env(monkeypatch)
    monkeypatch.setattr(
        diagnostics.mailer,
        "last_auth_delivery_errors",
        lambda: {
            "resend": {"errorCode": "PROVIDER_REJECTED", "message": "domain rejected"},
            "smtp": None,
        },
    )

    class SMTP:
        def verify(self):
            return None

    monkeypatch.setattr(diagnostics, "SMTPEmailProvider", SMTP)
    report = diagnostics.build_mail_config_diagnostics()

    assert report["hasResendApiKey"] is True
    assert report["resendFrom"] == "otp@pesaguard.co.ke"
    assert report["hasSmtpConfig"] is True
    assert report["smtpGoogleConfig"] == {
        "hostIsGmail": True,
        "portIs587": True,
        "starttlsEnabled": True,
        "sslDisabled": True,
        "fromMatchesUsername": True,
        "appPasswordLengthValid": False,
    }
    assert report["smtpVerification"]["status"] == "passed"
    assert report["lastProviderErrors"]["resend"]["errorCode"] == "PROVIDER_REJECTED"
    assert "re_private_key" not in str(report)
    assert "smtp-private-password" not in str(report)
    assert "account@gmail.com" not in str(report)


def test_mail_config_report_exposes_sanitized_smtp_verification_failure(monkeypatch):
    _configure_mail_env(monkeypatch)

    class SMTP:
        def verify(self):
            raise OSError("[Errno 101] Network is unreachable")

    monkeypatch.setattr(diagnostics, "SMTPEmailProvider", SMTP)
    report = diagnostics.build_mail_config_diagnostics()

    assert report["smtpVerification"]["status"] == "failed"
    assert report["smtpVerification"]["errorName"] == "OSError"
    assert report["smtpVerification"]["message"] == "[Errno 101] Network is unreachable"
