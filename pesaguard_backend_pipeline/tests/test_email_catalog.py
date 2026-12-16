from types import SimpleNamespace

import pytest

import communications.mailer as mailer


_TOKEN = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"
_INJECTION = '<img src=x onerror="alert(1)">'


def _payloads(app_origin="http://localhost:5173"):
    return [
        {
            "template": "verification_code",
            "to": "person@example.com",
            "code": "001234",
            "expires_in_minutes": 5,
            "user_id": "user-1",
            "otp_window_id": "otp-1",
        },
        {
            "template": "welcome",
            "to": "person@example.com",
            "user_id": "user-1",
            "display_name": _INJECTION,
            "dashboard_url": f"{app_origin}/onboarding",
        },
        {
            "template": "password_reset",
            "method": "link",
            "to": "person@example.com",
            "reset_url": f"{app_origin}/reset-password?token={_TOKEN}",
            "user_id": "user-1",
            "reset_id": "reset-1",
            "expires_in_minutes": 15,
        },
        {
            "template": "password_reset",
            "method": "code",
            "to": "person@example.com",
            "code": "987654",
            "user_id": "user-1",
            "otp_window_id": "otp-2",
            "expires_in_minutes": 5,
        },
        {"template": "password_changed", "to": "person@example.com", "user_id": "user-1", "event_id": "event-1"},
        {
            "template": "security_alert",
            "to": "person@example.com",
            "user_id": "user-1",
            "event_id": "event-2",
            "alert_type": "new_sign_in",
        },
        {
            "template": "onboarding_saved_reminder",
            "to": "person@example.com",
            "user_id": "user-1",
            "event_id": "event-3",
            "workspace_name": _INJECTION,
            "dashboard_url": f"{app_origin}/onboarding",
        },
        {
            "template": "verification_status",
            "to": "person@example.com",
            "organization_id": "org-1",
            "event_id": "event-4",
            "organization_name": _INJECTION,
            "status": "NEEDS_ATTENTION",
            "dashboard_url": f"{app_origin}/onboarding",
        },
        {
            "template": "workspace_activated",
            "to": "person@example.com",
            "user_id": "user-1",
            "event_id": "event-5",
            "workspace_name": _INJECTION,
            "dashboard_url": f"{app_origin}/dashboard",
        },
        {
            "template": "team_invite",
            "to": "person@example.com",
            "invitation_id": "invite-1",
            "organization_id": "org-1",
            "workspace_name": _INJECTION,
            "invited_by": "Workspace admin",
            "role": "finance",
            "invite_url": f"{app_origin}/accept-invite?token={_TOKEN}",
            "expires_in_days": 7,
        },
        {
            "template": "access_updated",
            "to": "person@example.com",
            "organization_id": "org-1",
            "event_id": "event-6",
            "user_id": "user-2",
            "workspace_name": _INJECTION,
            "change": "role_changed",
            "previous_role": "finance",
            "new_role": "read-only",
        },
        {
            "template": "mpesa_source_alert",
            "to": "person@example.com",
            "tenant_id": "tenant-1",
            "event_id": "event-7",
            "workspace_name": _INJECTION,
            "source_type": "Paybill",
            "issue": "credentials",
            "dashboard_url": f"{app_origin}/integrations",
        },
        {
            "template": "reconciliation_digest",
            "to": "person@example.com",
            "tenant_id": "tenant-1",
            "event_id": "event-8",
            "workspace_name": _INJECTION,
            "period_label": "2026-07-12",
            "matched_count": 8,
            "unmatched_count": 2,
            "exception_count": 1,
            "dashboard_url": f"{app_origin}/reconciliation",
        },
    ]


@pytest.mark.parametrize(
    ("runtime", "app_origin", "payload"),
    [
        pytest.param(runtime, app_origin, payload, id=f"{runtime}-{payload['template']}-{payload.get('method', 'default')}")
        for runtime, app_origin in (
            ("development", "http://localhost:5173"),
            ("test", "http://localhost:5173"),
            ("staging", "https://app.staging.pesaguard.co.ke"),
            ("production", "https://app.pesaguard.co.ke"),
        )
        for payload in _payloads(app_origin)
    ],
)
def test_catalog_templates_render_light_html_plain_text_and_support_reply_to(monkeypatch, runtime, app_origin, payload):
    sent = []
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", runtime)
    monkeypatch.delenv("PESAGUARD_APP_URL", raising=False)
    monkeypatch.setenv("RESEND_API_KEY", "catalog-test-key")
    monkeypatch.delenv("PESAGUARD_EMAIL_DIAGNOSTIC_PROVIDER", raising=False)
    monkeypatch.setattr(
        mailer,
        "build_resend_email_provider",
        lambda **_kwargs: SimpleNamespace(
            send=lambda request: sent.append(request)
            or SimpleNamespace(provider_message_id="catalog-message"),
        ),
    )
    monkeypatch.setattr(
        mailer,
        "build_smtp_email_provider",
        lambda: pytest.fail("SMTP must not be used after primary provider acceptance."),
    )

    result = mailer.dispatch_email_template(payload)

    assert result.ok is True
    request = sent[0]
    markup = request.variables["html"]
    text = request.message
    assert request.variables["reply_to"] == "support@pesaguard.co.ke"
    assert "<!doctype html>" in markup
    assert 'data-pesaguard-email-shell="1"' in markup
    assert f'src="{app_origin}/pesaguard-brand-mark-email.png"' in markup
    assert ">P</td>" not in markup
    assert "support@pesaguard.co.ke" in markup
    assert "support@pesaguard.co.ke" in text
    assert "© PesaGuard" in text
    assert "Ignore messages you did not request." in text
    assert "background-color:#12372b" not in markup.lower()
    assert "#0b0f14" not in markup.lower()
    assert "#121212" not in markup.lower()
    for banned in ("TextBee", "SMS", "CORS", "stack trace", "api.pesaguard.co.ke"):
        assert banned.lower() not in markup.lower()
        assert banned.lower() not in text.lower()
    if _INJECTION in str(payload.values()):
        assert _INJECTION not in markup
        assert "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;" in markup


def test_verification_template_contains_code_and_five_minute_security_copy(monkeypatch):
    requests = []
    monkeypatch.setenv("RESEND_API_KEY", "catalog-test-key")
    monkeypatch.delenv("PESAGUARD_EMAIL_DIAGNOSTIC_PROVIDER", raising=False)
    monkeypatch.setattr(
        mailer,
        "build_resend_email_provider",
        lambda **_kwargs: SimpleNamespace(
            send=lambda request: requests.append(request)
            or SimpleNamespace(provider_message_id="verification-message"),
        ),
    )

    result = mailer.dispatch_email_template(_payloads()[0])

    assert result.ok is True
    markup = requests[0].variables["html"]
    text = requests[0].message
    assert "001234" in markup and "001234" in text
    assert "expires in 5 minutes" in markup and "expires in 5 minutes" in text
    assert "If you did not request this code" in markup
    assert "If you did not request this code" in text
    assert "never share your verification code" in markup
    assert "never share your verification code" in text


def test_registry_rejects_missing_or_unexpected_fields_without_sending():
    with pytest.raises(ValueError, match="missing required fields"):
        mailer.dispatch_email_template({"template": "verification_code", "to": "person@example.com"})  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="unsupported fields"):
        mailer.dispatch_email_template({
            "template": "password_changed",
            "to": "person@example.com",
            "user_id": "user-1",
            "event_id": "event-1",
            "password": "do-not-accept",
        })  # type: ignore[arg-type]


def test_sensitive_provider_errors_are_redacted_from_logs(monkeypatch, caplog):
    monkeypatch.setenv("RESEND_API_KEY", "catalog-test-key")
    monkeypatch.setenv("PESAGUARD_EMAIL_DIAGNOSTIC_PROVIDER", "resend")
    monkeypatch.setattr(
        mailer,
        "build_resend_email_provider",
        lambda **_kwargs: SimpleNamespace(
            send=lambda _request: (_ for _ in ()).throw(
                RuntimeError("OTP 654321 token=secret-token password=secret-password")
            ),
        ),
    )

    result = mailer.dispatch_email_template(_payloads()[0])

    assert result.ok is False
    assert "654321" not in caplog.text
    assert "secret-token" not in caplog.text
    assert "secret-password" not in caplog.text


def test_resend_failure_uses_smtp_once_with_same_request_and_reply_to(monkeypatch):
    calls = []
    monkeypatch.setenv("RESEND_API_KEY", "catalog-test-key")
    monkeypatch.delenv("PESAGUARD_EMAIL_DIAGNOSTIC_PROVIDER", raising=False)
    monkeypatch.setattr(
        mailer,
        "build_resend_email_provider",
        lambda **_kwargs: SimpleNamespace(
            send=lambda request: calls.append(("resend", request))
            or (_ for _ in ()).throw(RuntimeError("Resend unavailable")),
        ),
    )
    monkeypatch.setattr(
        mailer,
        "build_smtp_email_provider",
        lambda: SimpleNamespace(
            send=lambda request: calls.append(("smtp", request))
            or SimpleNamespace(provider_message_id="smtp-message"),
        ),
    )

    result = mailer.dispatch_email_template(_payloads()[0])

    assert result.ok is True
    assert result.provider == "smtp"
    assert result.fallback_used is True
    assert [provider for provider, _request in calls] == ["resend", "smtp"]
    assert calls[0][1] is calls[1][1]
    assert calls[0][1].variables["reply_to"] == "support@pesaguard.co.ke"
