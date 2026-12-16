from datetime import datetime, timezone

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
    assert "background-color:#ffffff" in html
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
        "privacy_url": "https://www.pesaguard.co.ke/legal/privacy",
        "terms_url": "https://www.pesaguard.co.ke/legal/terms",
    }
    values.update(overrides)
    return render_application_submission_confirmation(**values)


def test_application_submission_email_renders_responsive_secure_tracking_and_escaped_values():
    email = _application_confirmation()

    assert email.subject == "PesaGuard | Your organization application has been received"
    assert "<!doctype html>" in email.html
    assert 'name="viewport"' in email.html
    assert 'width="600"' in email.html
    assert 'background-color:#ffffff' in email.html
    assert "Amina &amp; Sons &lt;Finance&gt;" in email.html
    assert "<script>" not in email.html
    assert "22 November 2026" in email.html
    assert "Current status" in email.html and ">Submitted<" in email.html
    assert "Track Application Progress" in email.html
    assert 'href="http://localhost:5173/applications/PG-ORG-2026-00125"' in email.html
    assert "Track Application Progress: http://localhost:5173/applications/PG-ORG-2026-00125" in email.text
    assert "Organization verification" in email.text
    assert "Application review" in email.text
    assert "Workspace preparation" in email.text
    assert "privacy_policy" not in email.html
    assert "support@pesaguard.co.ke" in email.html
    assert "https://www.pesaguard.co.ke/legal/privacy" in email.html
    assert "https://www.pesaguard.co.ke/legal/terms" in email.html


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


def test_application_receipt_uses_own_environment_not_the_legacy_url_hint(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    monkeypatch.setenv("PESAGUARD_EMAIL_APP_ORIGIN", "http://localhost:3200")
    email = _application_confirmation(tracking_url="http://localhost:3200/onboarding/status")
    assert 'href="http://localhost:3200/applications/PG-ORG-2026-00125"' in email.html

    monkeypatch.delenv("PESAGUARD_EMAIL_APP_ORIGIN")
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    email = _application_confirmation(tracking_url="http://localhost:3200/onboarding/status")
    assert 'href="https://app.pesaguard.co.ke/applications/PG-ORG-2026-00125"' in email.html
    assert "localhost" not in email.html and "localhost" not in email.text
