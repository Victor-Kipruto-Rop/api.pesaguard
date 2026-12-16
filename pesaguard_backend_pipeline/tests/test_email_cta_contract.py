"""Render real user email producers across every supported runtime; never send."""
import html
import re
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlsplit

import pytest

from pesaguard_backend_pipeline.communications import mailer
from pesaguard_backend_pipeline.email_cta import EmailCTAConfigurationError, email_origin

APP_ORIGINS = {
    "development": "http://localhost:5173",
    "test": "http://localhost:5173",
    "staging": "https://app.staging.pesaguard.co.ke",
    "production": "https://app.pesaguard.co.ke",
}
PUBLIC_ORIGINS = {
    "development": "http://localhost:3000",
    "test": "http://localhost:3000",
    "staging": "https://www.staging.pesaguard.co.ke",
    "production": "https://www.pesaguard.co.ke",
}
DEMO_TOKEN = "token-fixture-only_" + "a" * 32


def anchor_urls(markup):
    return {html.unescape(x) for x in re.findall(r'<a\s+[^>]*href="([^"]+)"', markup)}


@pytest.mark.parametrize("stage", APP_ORIGINS)
def test_account_application_html_and_text_point_to_actual_same_stage_actions(stage, monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", stage)
    for name in ("PESAGUARD_ENV", "ENVIRONMENT", "FLASK_ENV", "PESAGUARD_APP_URL",
                 "PESAGUARD_EMAIL_APP_ORIGIN", "PESAGUARD_EMAIL_PUBLIC_ORIGIN"):
        monkeypatch.delenv(name, raising=False)
    app = APP_ORIGINS[stage]
    public = PUBLIC_ORIGINS[stage]
    recipient = {"to": "cta-recipient@example.test", "user_id": "user-fixture"}
    deliveries = []
    monkeypatch.setattr(mailer, "_send", lambda **data: deliveries.append(data))
    cases = [
        (lambda: mailer.send_welcome_onboarding_email(**recipient, dashboard_url="https://app.pesaguard.co.ke/onboarding"), {app + "/onboarding"}),
        (lambda: mailer.send_onboarding_saved_reminder_email(**recipient, event_id="save", workspace_name="Test", dashboard_url="/onboarding"), {app + "/onboarding"}),
        (lambda: mailer.send_onboarding_completed_email(**recipient, event_id="submitted", workspace_name="Test", dashboard_url="/dashboard"), {app + "/onboarding/status"}),
        (lambda: mailer.send_password_reset_email(**recipient, reset_id="reset", reset_url=f"{app}/reset-password?token={DEMO_TOKEN}"), {f"{app}/reset-password?token={DEMO_TOKEN}"}),
        (lambda: mailer.send_team_invite_email(to=recipient["to"], invitation_id="invite", workspace_name="Test", invited_by="Test",
                                             invite_url=f"{app}/accept-invite?token={DEMO_TOKEN}"), {f"{app}/accept-invite?token={DEMO_TOKEN}"}),
        (lambda: mailer.send_new_login_detected_email(**recipient, login_event_id="login", ip_address="192.0.2.24", country="KE", device="Test"),
         {app + "/login?next=%2Factive-sessions", app + "/forgot-password"}),
        (lambda: mailer.send_password_changed_email(**recipient, event_id="password"), {app + "/login?next=%2Fsecurity", app + "/forgot-password"}),
        (lambda: mailer.send_credentials_changed_email(**recipient, event_id="credentials", credential_label="Test"), {app + "/login?next=%2Fsecurity", app + "/forgot-password"}),
        (lambda: mailer.send_security_alert_email(**recipient, event_id="security", alert_type="security_event"), {app + "/login?next=%2Fsecurity", app + "/forgot-password"}),
        (lambda: mailer.send_verification_otp_email(**recipient, code="123456", expires_in_minutes=5, otp_window_id="verify"), set()),
        (lambda: mailer.send_resend_otp_email(**recipient, code="123456", expires_in_minutes=5, otp_window_id="resend"), set()),
        (lambda: mailer.send_password_reset_otp_email(**recipient, code="123456", expires_in_minutes=5, otp_window_id="reset-code"), set()),
        (lambda: mailer.send_login_security_otp_email(**recipient, code="123456", ip_address="192.0.2.24", device="Test", otp_window_id="login-code"), set()),
        (lambda: mailer.send_request_tracking_otp_email(to=recipient["to"], code="123456", reference="PG-SYNTHETIC", challenge_id="track"), set()),
        (lambda: mailer.send_excess_otp_attempts_email(**recipient, challenge_id="code", purpose="sign-in"), set()),
        (lambda: mailer.send_access_updated_email(**recipient, organization_id="org", event_id="removed",
            workspace_name="Test", change="access_revoked", previous_role="member", new_role=None), set()),
    ]
    for render, expected in cases:
        render()
        recorded = deliveries.pop()
        links = anchor_urls(recorded["markup"])
        web = {link for link in links if not link.startswith("mailto:")}
        assert web == expected and all(link in recorded["text"] for link in expected)
        assert "mailto:support@pesaguard.co.ke" in links
        tokens = [link for link in web if "token" in parse_qs(urlsplit(link).query)]
        assert all(parse_qs(urlsplit(link).query) == {"token": [DEMO_TOKEN]} for link in tokens)
    assert deliveries == []
    for state, route in (("VERIFIED", "/onboarding/status"), ("NEEDS_ATTENTION", "/onboarding/documents")):
        rendered = mailer.render_org_verification_status_email(organization_name="Test", status=state)
        assert app + route in anchor_urls(rendered.html) and app + route in rendered.text
    activated = mailer.render_workspace_activated_email(workspace_name="Test")
    assert app + "/dashboard" in anchor_urls(activated.html) and app + "/dashboard" in activated.text
    receipt = mailer.render_application_submission_confirmation(
        user_name="Test", organization_name="Test", application_reference="PG-TEST-0001",
        submitted_at=datetime(2026, 1, 1, tzinfo=timezone.utc), application_status="submitted", mpesa_accounts=[],
        tracking_url="https://app.pesaguard.co.ke/onboarding/status",
        terms_url="https://www.pesaguard.co.ke/terms", privacy_url="https://www.pesaguard.co.ke/privacy",
    )
    for link in (app + "/applications/PG-TEST-0001", public, "https://www.pesaguard.co.ke/terms", "https://www.pesaguard.co.ke/privacy"):
        assert link in anchor_urls(receipt.html) and link in receipt.text


@pytest.mark.parametrize("stage", APP_ORIGINS)
def test_only_current_surface_configuration_can_carry_one_time_actions(stage, monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", stage)
    for name in ("PESAGUARD_APP_URL", "PESAGUARD_EMAIL_APP_ORIGIN"):
        monkeypatch.delenv(name, raising=False)
    expected = APP_ORIGINS[stage]
    for other in set(APP_ORIGINS.values()) - {expected}:
        with pytest.raises(EmailCTAConfigurationError):
            email_origin("app", configured_value=other)
        assert mailer._safe_one_time_url(f"{other}/accept-invite?token={DEMO_TOKEN}", path="/accept-invite") is None
    for invalid in (expected + "/account", expected + "?next=", expected + "#token", "https://elsewhere.example"):
        with pytest.raises(EmailCTAConfigurationError):
            email_origin("app", configured_value=invalid)
    good = f"{expected}/accept-invite?token={DEMO_TOKEN}"
    assert mailer._safe_one_time_url(good, path="/accept-invite") == good
    assert mailer._safe_one_time_url(good + "&next=%2Fdashboard", path="/accept-invite") is None


def test_explicit_local_ports_and_internal_api_host_are_separate(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    monkeypatch.setenv("PESAGUARD_API_URL", "http://dashboard_api:5001")
    monkeypatch.delenv("PESAGUARD_EMAIL_API_ORIGIN", raising=False)
    assert email_origin("api") == "http://localhost:5001"
    assert email_origin("app", configured_value="http://127.0.0.1:3200/") == "http://127.0.0.1:3200"
    with pytest.raises(EmailCTAConfigurationError):
        email_origin("api", configured_value="http://dashboard_api:5001")
