"""Verify that production senders put the same safe CTA in MIME text and HTML."""
from html.parser import HTMLParser
from unittest.mock import Mock

import pytest

from communications import mailer
from email_service import EmailService
import notifier


class _Links(HTMLParser):
    def __init__(self, markup):
        super().__init__()
        self.links = []
        self.feed(markup)

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.links.append(dict(attrs).get("href"))


def _assert_action(message, expected):
    assert expected in _Links(message["markup"]).links
    assert expected in message["text"]


@pytest.mark.parametrize(("runtime", "origin"), [
    ("development", "http://localhost:5173"),
    ("test", "http://localhost:5173"),
    ("staging", "https://app.staging.pesaguard.co.ke"),
    ("production", "https://app.pesaguard.co.ke"),
])
def test_operational_senders_use_the_fixed_route_for_the_runtime(monkeypatch, runtime, origin):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", runtime)
    transport = Mock(return_value=mailer.MailResult(ok=True, message_id="synthetic-id"))
    monkeypatch.setattr(mailer, "send_event_email", transport)

    common = {"to": "synthetic@example.test", "tenant_id": "fixture-tenant-id", "event_id": "fixture-event-id"}
    scenarios = [
        (mailer.send_mpesa_source_alert_email, "/data-sources?setup=mpesa", {
            "workspace_name": "Sample Workspace", "source_type": "Paybill", "issue": "credentials",
            "dashboard_url": "https://untrusted.example.test/onboarding",
        }),
        (mailer.send_reconciliation_digest_email, "/reconciliation", {
            "workspace_name": "Sample Workspace", "period_label": "2026-11",
            "matched_count": 2, "unmatched_count": 1, "exception_count": 1,
            "dashboard_url": "https://app.pesaguard.co.ke/workspace",
        }),
        (mailer.send_reconciliation_mismatch_email, "/exceptions", {
            "transaction_reference": "FIXTURE-TRANS-01", "summary": "untrusted details",
        }),
        (mailer.send_webhook_failure_email, "/webhooks", {
            "webhook_id": "fixture-hook-id", "attempts": 2, "error_summary": "untrusted details",
        }),
    ]
    for sender, path, kwargs in scenarios:
        assert sender(**common, **kwargs).ok
        message = transport.call_args.kwargs
        expected = origin + path
        _assert_action(message, expected)
        assert "untrusted.example.test" not in message["markup"]
        assert all("fixture-" not in href for href in _Links(message["markup"]).links if href)

    assert mailer.send_billing_event_email(**common, event_name="fixture", summary="private fixture").ok
    _assert_action(transport.call_args.kwargs, "mailto:support@pesaguard.co.ke")


@pytest.mark.parametrize("locale", ["en", "sw"])
def test_legacy_operational_mail_builders_provide_text_and_html_actions(monkeypatch, locale):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "staging")
    monkeypatch.setenv("ALERT_EMAIL_RECIPIENTS", "synthetic@example.test")
    transport = Mock(return_value=mailer.MailResult(ok=True, message_id="synthetic-id"))
    monkeypatch.setattr(notifier, "send_transactional_email", transport)

    service = EmailService()
    for name, path in [("reconciliation", "/reconciliation"), ("escalation", "/exceptions"), ("summary", "/dashboard")]:
        content = {
            "markup": getattr(service, f"_build_{name}_html")({}, locale),
            "text": getattr(service, f"_build_{name}_text")({}, locale),
        }
        _assert_action(content, f"https://app.staging.pesaguard.co.ke{path}")

    assert notifier.send_email_alert({"trans_id": "FIXTURE", "tenant_id": "fixture-tenant"}, locale)
    _assert_action(transport.call_args.kwargs, "https://app.staging.pesaguard.co.ke/exceptions")


def test_bad_app_configuration_stops_mail_without_raising_into_operation(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "staging")
    monkeypatch.setenv("PESAGUARD_EMAIL_APP_ORIGIN", "https://app.pesaguard.co.ke")
    monkeypatch.setenv("ALERT_EMAIL_RECIPIENTS", "synthetic@example.test")
    transport = Mock(side_effect=AssertionError("cannot send a cross-environment action"))
    monkeypatch.setattr(mailer, "send_event_email", transport)
    monkeypatch.setattr(notifier, "send_transactional_email", transport)
    result = mailer.send_webhook_failure_email(
        to="synthetic@example.test", tenant_id="fixture", event_id="fixture",
        webhook_id="fixture", attempts=2, error_summary="fixture",
    )
    assert not result.ok and result.error_code == "EMAIL_CTA_CONFIGURATION_ERROR"
    assert not notifier.send_email_alert({"trans_id": "FIXTURE"})
    service = EmailService()
    monkeypatch.setattr(service, "_send_email", transport)
    assert service._send_operational_report(
        "synthetic@example.test", "Synthetic report",
        service._build_reconciliation_html, service._build_reconciliation_text, {}, "en",
        template_type="RECONCILIATION_REPORT",
    ) == (False, "EMAIL_CTA_CONFIGURATION_ERROR")
    transport.assert_not_called()
