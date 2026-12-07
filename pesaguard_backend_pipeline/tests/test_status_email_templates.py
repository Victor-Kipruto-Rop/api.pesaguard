import pytest

from status_email_templates import render_status_email


@pytest.fixture(autouse=True)
def _production_email_urls(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")


def test_all_status_lifecycle_templates_render_html_and_plain_text():
    event_types = [
        "subscription_confirmation",
        "service_status_change",
        "incident_opened",
        "incident_update",
        "incident_resolved",
        "maintenance_scheduled",
        "maintenance_update",
        "maintenance_started",
        "maintenance_completed",
        "maintenance_cancelled",
        "subscription_preferences",
        "subscription_unsubscribed",
    ]
    for event_type in event_types:
        subject, text, html = render_status_email(event_type, {
            "message": "A service event occurred.",
            "action_url": "https://status.pesaguard.co.ke/",
            "details": {"Service": "PesaGuard API", "State": "Operational"},
        })
        assert subject.startswith("PesaGuard") or event_type == "subscription_confirmation"
        assert "A service event occurred." in text
        assert "PesaGuard" in html
        assert "View PesaGuard status" in html or "Confirm email subscription" in html


def test_status_email_template_escapes_untrusted_event_content():
    _, text, html = render_status_email("incident_opened", {
        "message": "<script>alert(1)</script>",
        "details": {"Incident": "<img src=x onerror=alert(1)>"},
    })
    assert "<script>" not in html
    assert "<img src=x" not in html
    assert "&lt;script&gt;" in html
    assert "<script>" in text
