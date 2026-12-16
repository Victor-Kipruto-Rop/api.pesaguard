from datetime import datetime, timezone

import pytest

from email_service import EmailService


def _service() -> EmailService:
    return EmailService()


def test_reconciliation_email_uses_branded_responsive_layout():
    html = _service()._build_reconciliation_html(
        {
            "total_discrepancies": 18,
            "resolved": 12,
            "pending": 6,
            "sla_compliance": 92,
            "avg_resolution_time": 14,
        },
        locale="en",
    )

    assert "<!doctype html>" in html
    assert 'lang="en"' in html
    assert 'name="viewport"' in html
    assert "PesaGuard" in html
    assert "background:#FFFFFF" in html
    assert "Total discrepancies" in html
    assert ">92<span" in html
    assert "14 minutes" in html
    assert "role=\"presentation\"" in html


def test_escalation_email_escapes_untrusted_values_and_formats_decimal_amount():
    html = _service()._build_escalation_html(
        {
            "anomaly_type": "<script>alert(1)</script>",
            "severity": "high",
            "amount": "9007199254740992.01",
            "trans_id": 'txn-" onmouseover="alert(1)',
            "detected_at": "2026-07-04T00:00:00Z",
        },
        locale="en",
    )

    assert "<script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "txn-&quot; onmouseover=&quot;alert(1)" in html
    assert "KES 9,007,199,254,740,992.01" in html
    assert 'background-color:#fff0ef' in html
    assert "04 Jul 2026, 03:00 EAT" in html


def test_summary_email_renders_swahili_labels_and_escapes_values():
    html = _service()._build_summary_html(
        {
            "total_incidents": '<img src=x onerror="alert(1)">',
            "resolved_today": 3,
            "pending": 2,
        },
        locale="sw",
    )

    assert 'lang="sw"' in html
    assert "Muhtasari wa Kila Siku" in html
    assert "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;" in html
    assert "<img src=x" not in html
    assert "Zilizotatuliwa Leo" in html


def test_account_notice_and_generic_email_use_branded_shell(monkeypatch):
    service = _service()
    sent = {}

    def capture(recipient, subject, html_content, text_content=None, **_kwargs):
        sent.update(
            recipient=recipient,
            subject=subject,
            html=html_content,
            text=text_content,
        )
        return True, None

    monkeypatch.setattr(service, "_send_email", capture)
    message = 'Your verification code is <123456>.'

    assert service.send_email("user@example.test", "Account verification", "<p>Confirm your email.</p>", "Confirm your email.") == (True, None)
    assert 'data-pesaguard-email-shell="1"' in sent["html"]
    assert "<p>Confirm your email.</p>" in sent["html"]
    assert sent["text"] == "Confirm your email."
    assert message not in service.build_notice_html("Verify account", message)
    assert "&lt;123456&gt;" in service.build_notice_html("Verify account", message)


def test_team_invitation_email_includes_role_specific_access_and_acceptance_steps(monkeypatch):
    from types import SimpleNamespace

    from communications import mailer

    sent = []

    def capture_email(**kwargs):
        sent.append(kwargs)
        return SimpleNamespace(ok=True)

    monkeypatch.setattr(mailer, "send_event_email", capture_email)
    role_details = {
        "analyst": "Analyze transactions and reconciliation, investigate discrepancies, and access permitted reporting.",
        "auditor": "Read-only access to transaction records, reconciliation history, reports, and audit trails.",
    }

    for role, description in role_details.items():
        result = mailer.send_team_invite_email(
            to=f"{role}@example.com",
            invitation_id=f"invite-{role}",
            organization_id="org-123",
            workspace_name="Example & Sons",
            invited_by="Workspace Owner",
            role=role,
            invite_url=f"https://app.pesaguard.co.ke/accept-invite?token={'A' * 43}",
            expires_in_days=7,
            invitee_name="Ada & Alex" if role == "analyst" else None,
        )
        message = sent[-1]

        assert result.ok is True
        assert message["subject"] == "You're invited to join Example & Sons on PesaGuard"
        assert role.title() in message["text"]
        assert f"Role access: {description}" in message["text"]
        assert f"Invited email: {role}@example.com" in message["text"]
        assert "Sign in or create a PesaGuard account" in message["text"]
        assert "select Accept Invitation" in message["text"]
        assert "do not use the link" in message["text"]
        assert f"Role access:</strong> {description}" in message["markup"]
        assert f"Invited email:</strong> {role}@example.com" in message["markup"]
        assert "Accept invitation" in message["markup"]
        assert "&amp; Sons" in message["markup"]
        assert message["idempotency_key"] == f"team-invite/org-123/invite-{role}"
        if role == "analyst":
            assert "Hi Ada & Alex," in message["text"]
            assert "Hi <strong>Ada &amp; Alex</strong>" in message["markup"]


def test_discrepancy_alert_email_is_branded_and_escapes_provider_values():
    from notifier import _format_alert_html

    html = _format_alert_html(
        {
            "trans_id": 'transaction<svg onload="alert(1)">',
            "severity": "critical",
            "anomaly_type": "<script>alert(1)</script>",
            "amount": "1200.25",
            "detected_at": "2026-07-04T00:00:00Z",
        },
    )

    assert 'data-pesaguard-email-shell="1"' in html
    assert "PESAGUARD ALERT" in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "&lt;svg onload=&quot;alert(1)&quot;&gt;" in html
    assert "<script>" not in html


@pytest.fixture(autouse=True)
def _production_email_urls(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")


def _application_confirmation(**overrides):
    from communications.mailer import render_application_submission_confirmation

    values = {
        "user_name": "Amina <script>alert(1)</script>",
        "organization_name": 'Amina & Sons <Finance>',
        "application_reference": "PG-ORG-2026-00125",
        "submitted_at": datetime(2026, 11, 22, 10, tzinfo=timezone.utc),
        "application_status": "submitted",
        "mpesa_accounts": [],
        "tracking_url": "https://app.pesaguard.co.ke/onboarding/status",
        "privacy_url": "https://www.pesaguard.co.ke/privacy",
        "terms_url": "https://www.pesaguard.co.ke/terms",
    }
    values.update(overrides)
    return render_application_submission_confirmation(**values)


def test_application_submission_email_renders_responsive_secure_tracking_and_escaped_values():
    email = _application_confirmation()

    assert email.subject == "PesaGuard | Your organization application has been received"
    assert "<!doctype html>" in email.html
    assert 'name="viewport"' in email.html
    assert 'width="600"' in email.html
    assert "background:#FFFFFF" in email.html
    assert "Amina &amp; Sons &lt;Finance&gt;" in email.html
    assert "<script>" not in email.html
    assert "22 November 2026" in email.html
    assert "Current status" in email.html and ">Submitted<" in email.html
    assert "Track Application Progress" in email.html
    assert 'href="https://app.pesaguard.co.ke/onboarding/status"' in email.html
    assert "Track Application Progress: https://app.pesaguard.co.ke/onboarding/status" in email.text
    assert "Organization verification" in email.text
    assert "Application review" in email.text
    assert "Workspace preparation" in email.text
    assert "privacy_policy" not in email.html
    assert "support@pesaguard.co.ke" in email.html
    assert "https://www.pesaguard.co.ke/privacy" in email.html
    assert "https://www.pesaguard.co.ke/terms" in email.html


def test_application_submission_email_conditional_mpesa_status_and_resubmission_copy():
    email = _application_confirmation(
        mpesa_accounts=[{
            "channel": "buy_goods",
            "environment": "sandbox",
            "connection_status": "connected",
            "consumer_secret": "must-not-be-rendered",
        }],
        is_resubmission=True,
    )

    assert email.subject == "PesaGuard | Your updated organization application has been received"
    assert "Your updated application has been submitted successfully!" in email.html
    assert "Buy Goods Till - Sandbox: Connected" in email.html
    assert "M-Pesa configuration: Configured" in email.text
    assert "must-not-be-rendered" not in email.html
    assert "must-not-be-rendered" not in email.text


def test_application_submission_email_allows_local_tracking_only_outside_production(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    monkeypatch.setenv("PESAGUARD_APP_URL", "http://127.0.0.1:5173")
    monkeypatch.setenv("PESAGUARD_PUBLIC_SITE_URL", "http://127.0.0.1:3000")
    email = _application_confirmation(
        tracking_url="http://127.0.0.1:5173/onboarding/status",
        privacy_url="http://127.0.0.1:3000/privacy",
        terms_url="http://127.0.0.1:3000/terms",
    )
    assert 'href="http://127.0.0.1:5173/onboarding/status"' in email.html

    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    try:
        _application_confirmation(tracking_url="http://127.0.0.1:5173/onboarding/status")
    except ValueError as error:
        assert str(error) == "Workspace email URL must be a configured PesaGuard application route."
    else:
        raise AssertionError("production must reject local tracking URLs")
