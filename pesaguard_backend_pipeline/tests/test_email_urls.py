from urllib.parse import parse_qs, urlsplit

import pytest

from communications import mailer
from communications.urls import (
    admin_url,
    api_url,
    app_url,
    app_redirect_url,
    docs_url,
    is_url_for,
    public_url,
    status_url,
)


_URL_ENV = (
    "PESAGUARD_APP_URL",
    "PESAGUARD_PUBLIC_SITE_URL",
    "NEXT_PUBLIC_SITE_URL",
    "PESAGUARD_ADMIN_APP_URL",
    "PESAGUARD_DOCS_URL",
    "PESAGUARD_STATUS_URL",
    "PESAGUARD_PUBLIC_API_BASE_URL",
    "PESAGUARD_API_URL",
)


def _clear_url_overrides(monkeypatch):
    for name in _URL_ENV:
        monkeypatch.delenv(name, raising=False)


def test_local_urls_use_each_configured_frontend_port(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    _clear_url_overrides(monkeypatch)

    assert app_url("/reset-password") == "http://127.0.0.1:5173/reset-password"
    assert public_url("/privacy") == "http://127.0.0.1:3000/privacy"
    assert admin_url("/applications") == "http://127.0.0.1:5174/applications"
    assert docs_url("/api") == "http://127.0.0.1:4173/api"
    assert status_url("/") == "http://127.0.0.1:4174/"
    assert api_url("/health") == "http://127.0.0.1:5001/health"


def test_production_urls_use_canonical_domains_and_reject_localhost(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    _clear_url_overrides(monkeypatch)

    assert app_url("/dashboard") == "https://app.pesaguard.co.ke/dashboard"
    assert public_url("/privacy") == "https://www.pesaguard.co.ke/privacy"
    assert admin_url("/applications") == "https://admin.pesaguard.co.ke/applications"
    assert docs_url("/") == "https://docs.pesaguard.co.ke/"
    assert status_url("/") == "https://status.pesaguard.co.ke/"
    assert api_url("/health") == "https://api.pesaguard.co.ke/health"

    monkeypatch.setenv("PESAGUARD_APP_URL", "http://localhost:5173")
    with pytest.raises(ValueError, match="trusted HTTPS origin"):
        app_url("/dashboard")


def test_staging_urls_use_configured_staging_origins(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "staging")
    _clear_url_overrides(monkeypatch)

    assert app_url("/dashboard") == "https://staging-app.pesaguard.co.ke/dashboard"
    assert public_url("/") == "https://staging.pesaguard.co.ke/"
    assert admin_url("/") == "https://staging-admin.pesaguard.co.ke/"
    assert api_url("/") == "https://api.staging.pesaguard.co.ke/"
    assert docs_url("/") == "https://docs.pesaguard.co.ke/"
    assert status_url("/") == "https://status.pesaguard.co.ke/"


def test_url_overrides_are_validated_and_token_values_are_encoded(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    _clear_url_overrides(monkeypatch)
    monkeypatch.setenv("PESAGUARD_APP_URL", "http://localhost:5179/")
    target = app_url(
        "/accept-invite",
        query={"token": "token+/=value"},
        fragment={"next": "/dashboard?tab=recent"},
    )
    parsed = urlsplit(target)

    assert parsed.netloc == "localhost:5179"
    assert parsed.path == "/accept-invite"
    assert parse_qs(parsed.query) == {"token": ["token+/=value"]}
    assert parse_qs(parsed.fragment) == {"next": ["/dashboard?tab=recent"]}
    assert is_url_for("app", target)

    monkeypatch.setenv("PESAGUARD_APP_URL", "http://localhost:5179/not-an-origin")
    with pytest.raises(ValueError, match="trusted local origin"):
        app_url("/dashboard")
    with pytest.raises(ValueError, match="relative URL"):
        app_redirect_url("https://attacker.example/login")


def test_one_time_email_links_keep_only_valid_tokens_in_current_app_origin(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    _clear_url_overrides(monkeypatch)
    token = "a" * 43
    valid = f"http://127.0.0.1:5173/reset-password?token={token}"

    assert mailer._safe_one_time_url(valid, path="/reset-password") == valid
    assert mailer._safe_one_time_url(
        f"https://app.pesaguard.co.ke/reset-password?token={token}",
        path="/reset-password",
    ) is None
    assert mailer._safe_one_time_url(
        f"http://127.0.0.1:5173/accept-invite?token={token}",
        path="/reset-password",
    ) is None
    invitation = app_url("/accept-invite", query={"token": token})
    assert mailer._safe_one_time_url(invitation, path="/accept-invite") == invitation


def test_branded_email_shell_does_not_leak_urls_between_environments(monkeypatch):
    from email_branding import ensure_branded_email_html

    _clear_url_overrides(monkeypatch)
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    production_markup = ensure_branded_email_html(
        "<p>Message</p>",
        title="Production email",
        preheader="Production email",
    )
    assert "https://app.pesaguard.co.ke/pesaguard-brand-mark-email.png" in production_markup
    assert "https://www.pesaguard.co.ke/support" in production_markup
    assert "localhost" not in production_markup
    assert "127.0.0.1" not in production_markup

    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    development_markup = ensure_branded_email_html(
        "<p>Message</p>",
        title="Development email",
        preheader="Development email",
    )
    assert "http://127.0.0.1:5173/pesaguard-brand-mark-email.png" in development_markup
    assert "http://127.0.0.1:3000/support" in development_markup
    assert "https://app.pesaguard.co.ke" not in development_markup
    assert "https://www.pesaguard.co.ke" not in development_markup


def test_status_email_action_uses_the_active_status_site(monkeypatch):
    from status_email_templates import render_status_email

    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    _clear_url_overrides(monkeypatch)
    action_url = status_url("/incidents.html")
    _subject, text, markup = render_status_email(
        "incident_opened",
        {"message": "A service incident occurred.", "action_url": action_url},
    )

    assert action_url == "http://127.0.0.1:4174/incidents.html"
    assert action_url in text
    assert f'href="{action_url}"' in markup
