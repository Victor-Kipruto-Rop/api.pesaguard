"""Security and regression tests for Resend email rendering."""

import pytest

from pesaguard_backend_pipeline.communications.providers.resend import ResendEmailProvider


def test_render_html_includes_https_pesaguard_action_link():
    rendered = ResendEmailProvider._render_html(
        "Account update",
        "Your request was received.",
        {
            "action_url": "https://pesaguard.co.ke/app",
            "action_label": "Open dashboard",
        },
    )

    assert 'href="https://pesaguard.co.ke/app"' in rendered
    assert ">Open dashboard</a>" in rendered


@pytest.mark.parametrize(
    "action_url",
    [
        "http://pesaguard.co.ke/app",
        "https://attacker.example/app",
        "https://pesaguard.co.ke.attacker.example/app",
        "https://user:password@pesaguard.co.ke/app",
        "https://[::1",
        "javascript:alert(1)",
    ],
)
def test_render_html_omits_invalid_action_links_without_raising(action_url):
    rendered = ResendEmailProvider._render_html(
        "Account update",
        "Your request was received.",
        {"action_url": action_url, "action_label": "Open dashboard"},
    )

    assert "<a href=" not in rendered


def test_render_html_omits_oversized_action_link():
    rendered = ResendEmailProvider._render_html(
        "Account update",
        "Your request was received.",
        {"action_url": "https://pesaguard.co.ke/" + ("a" * 2050)},
    )

    assert "<a href=" not in rendered
