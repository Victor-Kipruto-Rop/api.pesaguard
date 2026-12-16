"""Render-only checks for the shared email-safe PesaGuard style."""

from html.parser import HTMLParser

from communications import mailer
from email_branding import ensure_branded_email_html, render_branded_email, render_email_action
from status_email_templates import render_status_email


class EmailMarkup(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.anchors = []
        self.tables = []
        self.images = []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "a":
            self.anchors.append(attrs["href"])
        if tag == "table":
            self.tables.append(attrs)
        if tag == "img":
            self.images.append(attrs)


def test_shared_shell_works_as_solid_email_markup_without_advanced_css():
    markup = render_branded_email(
        "Confirm <email>", "Hidden & escaped", "<p>Keep this content.</p>",
        locale="sw", eyebrow="<Account>",
    )
    tables = EmailMarkup(markup).tables
    assert sum(table.get("data-pesaguard-email-shell") == "1" for table in tables) == 1
    assert all(table.get("role") == "presentation" for table in tables)
    assert {table.get("bgcolor") for table in tables} >= {"#f2f8f3", "#e8f4eb", "#ffffff"}
    assert 'width="100%"' in markup and "max-width:600px" in markup
    assert '<!--[if mso]>' in markup
    assert 'lang="sw"' in markup
    assert "Confirm &lt;email&gt;" in markup and "&lt;Account&gt;" in markup
    assert "Hidden &amp; escaped" in markup and "mso-hide:all" in markup
    assert not any(value in markup.lower() for value in ("backdrop-filter", "rgba(", "var(--", "linear-gradient"))
    assert ensure_branded_email_html(markup, title="ignored", preheader="ignored") == markup


def test_fragment_is_wrapped_with_the_new_style_once():
    markup = ensure_branded_email_html(
        "<!doctype html><html><body><p>Original text</p></body></html>",
        title="New contact enquiry", preheader="A request was received",
    )
    assert markup.count("<html") == 1
    assert markup.count("Original text") == 1
    assert markup.count('data-pesaguard-email-shell="1"') == 1


def test_forest_action_preserves_query_and_fragment_without_double_encoding():
    target = "https://www.pesaguard.co.ke/assisted-onboarding/track?reference=TEST-1&case=a%2Fb#token=fixture"
    action = render_email_action("Track & review", target)
    assert EmailMarkup(action).anchors == [target]
    assert 'bgcolor="#15392d"' in action
    assert "mso-padding-alt" in action and "color:#ffffff" in action
    assert "Track &amp; review" in action


def test_otp_and_password_reset_keep_text_security_copy_and_exact_link(monkeypatch):
    recorded = {}

    def capture(**payload):
        recorded.update(payload)
        return mailer.MailResult(True)

    monkeypatch.setattr(mailer, "_send", capture)
    otp_text, otp_html = mailer._verification_email_content("045671", 5, "Verify your email")
    assert "045671" in otp_text and "045671" in otp_html
    assert "expires in 5 minutes" in otp_text and "expires in 5 minutes" in otp_html
    assert 'bgcolor="#e8f4eb"' in otp_html
    target = "http://localhost:5173/reset-password?token=FixtureOnly0123456789abcdefghijklmnop"
    mailer.send_password_reset_email(to="fixture@example.test", reset_url=target, expires_in_minutes=10, user_id="fixture", reset_id="test")
    assert target in recorded["text"]
    assert "can be used once" in recorded["text"]
    assert "can only be used once" in recorded["markup"]
    assert EmailMarkup(recorded["markup"]).anchors.count(target) == 2


def test_status_email_has_matching_shell_and_original_secure_action():
    target = "http://localhost:4175/#confirm=synthetic-confirmation-token"
    subject, plain, markup = render_status_email("subscription_confirmation", {
        "message": "Confirm your email.",
        "details": {"service_name": "<PesaGuard API>"},
        "action_url": target,
        "action_label": "Confirm email",
    })
    assert subject == "Confirm your PesaGuard status updates"
    assert target in plain and "Confirm email" in plain
    assert EmailMarkup(markup).anchors[0] == target
    assert "&lt;PesaGuard API&gt;" in markup
    assert 'bgcolor="#15392d"' in markup and 'bgcolor="#e8f4eb"' in markup


def test_brand_icon_is_decorative_and_does_not_replace_wordmark():
    markup = render_branded_email("Heading", "Preview", "<p>Example body</p>")
    images = EmailMarkup(markup).images
    assert len(images) == 1
    assert images[0]["src"].endswith("/pesaguard-brand-mark-email.png")
    assert images[0]["alt"] == ""
    assert ">PesaGuard</td>" in markup


def test_saved_onboarding_reminder_uses_shared_forest_action(monkeypatch):
    recorded = {}

    def capture(**payload):
        recorded.update(payload)
        return mailer.MailResult(True)

    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "test")
    monkeypatch.setenv("PESAGUARD_APP_URL", "http://localhost:5173")
    monkeypatch.setattr(mailer, "_send", capture)
    destination = "http://localhost:5173/onboarding"
    result = mailer.send_onboarding_saved_reminder_email(
        to="fixture@example.test", user_id="fixture", event_id="saved",
        workspace_name="Payments & Finance", dashboard_url=destination,
    )
    assert result.ok
    assert recorded["idempotency_key"] == "onboarding-saved-reminder/fixture/saved"
    assert f"Continue workspace setup: {destination}" in recorded["text"]
    assert 'data-pesaguard-email-shell="1"' in recorded["markup"]
    assert "Payments &amp; Finance" in recorded["markup"]
    assert render_email_action("Continue workspace setup", destination) in recorded["markup"]
    assert EmailMarkup(recorded["markup"]).anchors.count(destination) == 1
