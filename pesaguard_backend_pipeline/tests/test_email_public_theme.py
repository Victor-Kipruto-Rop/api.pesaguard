from html.parser import HTMLParser

from communications.providers.resend import ResendEmailProvider
from email_branding import render_branded_email, render_email_action
from status_email_templates import render_status_email


class _HTMLTags(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.tags = []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


def test_shell_has_mint_fallback_and_glass_enhancement():
    markup = render_branded_email("Account update", "Preview", "<p>Account details</p>")
    tags = _HTMLTags(markup).tags
    shell = next(attrs for tag, attrs in tags if "data-pesaguard-email-shell" in attrs)
    assert shell["bgcolor"] == "#F8FCF7"
    assert "linear-gradient" in shell["style"]
    assert 'bgcolor="#FBFDF8"' in markup
    assert "radial-gradient" in markup
    assert "backdrop-filter" not in markup
    assert "width:100%;max-width:600px" in shell["style"]


def test_cta_centering_has_html_fallback_and_escapes_once():
    action_url = "https://app.pesaguard.co.ke/reset-password?token=abc&ref=def"
    button = render_email_action("Review <workspace>", action_url, accessible_label='Review "Example"')
    table, outer, inner, cell, link = [
        attrs for tag, attrs in _HTMLTags(button).tags if tag in {"table", "td", "a"}
    ]
    assert table["width"] == "100%"
    assert outer["align"] == "center"
    assert "text-align:center" in outer["style"]
    assert inner["align"] == cell["align"] == "center"
    assert cell["bgcolor"] == "#2CB34A"
    assert "border-radius:999px" in cell["style"]
    assert link["href"] == action_url
    assert link["aria-label"] == 'Review "Example"'
    assert "Review &lt;workspace&gt;" in button


def test_status_and_resend_fallback_use_shared_button(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    dest = "https://status.pesaguard.co.ke/"
    _, plain, status = render_status_email("maintenance_completed", {"action_url": dest})
    generic = ResendEmailProvider._render_html("Update", "Service update.", {"action_url": dest})
    assert dest in plain
    for markup in (status, generic):
        assert markup.count('data-pesaguard-email-cta="1"') == 1
        assert f'href="{dest}"' in markup
    blocked = ResendEmailProvider._render_html(
        "Update", "Service update.", {"action_url": "https://other.example/"}
    )
    assert 'data-pesaguard-email-cta="1"' not in blocked
