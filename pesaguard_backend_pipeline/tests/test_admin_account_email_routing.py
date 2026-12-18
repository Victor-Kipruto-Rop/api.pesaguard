import re
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from communications import email_catalog, mailer
from communications.admin_email_copy import ADMIN_ACCOUNT_EMAIL_COPY


@pytest.mark.parametrize(
    "environment,host",
    [("production", "admin.pesaguard.co.ke"), ("staging", "staging-admin.pesaguard.co.ke")],
)
def test_admin_account_catalog_has_distinct_copy_and_admin_actions(monkeypatch, environment, host):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", environment)
    monkeypatch.delenv("PESAGUARD_ADMIN_APP_URL", raising=False)
    subjects, bodies = set(), set()
    for key, copy in ADMIN_ACCOUNT_EMAIL_COPY.items():
        if email_catalog.EMAIL_CATALOG[key].secure_existing_flow:
            continue  # Email changes keep their existing two-recipient notification path.
        kwargs = {
            "event_reference": f"sample-{key}",
            "template_variables": {"event_timestamp": datetime(2026, 12, 18, tzinfo=UTC)},
            "recipient_name": "Test Operator",
            "recipient_email": "operator@example.test",
            "admin_account": True,
        }
        body = email_catalog.render_catalog_email(key, **kwargs)
        target = f"https://{host}" + ("/forgot-password" if copy.recovery else "/")
        assert body.subject == copy.subject
        assert copy.lead in body.text
        assert copy.next_step in body.text
        assert copy.lead in body.html
        assert copy.next_step in body.html
        assert f"{copy.cta}: {target}" in body.text
        assert f'href="{target}"' in body.html
        assert not any(".pesaguard.co.ke/" in url and "app.pesaguard" in url
                       for url in re.findall(r'href="([^"]+)"', body.html))
        assert body.subject not in subjects and copy.lead not in bodies
        subjects.add(body.subject)
        bodies.add(copy.lead)
        with pytest.raises(ValueError, match="correct Admin destination"):
            email_catalog.render_catalog_email(key, action_url="https://app.pesaguard.co.ke/dashboard", **kwargs)


def test_queue_chooses_admin_variant_by_persisted_role_only(monkeypatch):
    calls = []
    monkeypatch.setattr(email_catalog, "_queue_catalog_email", lambda *args, **kwargs: calls.append(kwargs))
    monkeypatch.setattr(email_catalog, "queue_security_in_app_notification", lambda *args, **kwargs: None)
    def account(roles):
        return SimpleNamespace(id="fixture", status="active", tenant_id="fixture-tenant", username="Fixture",
                               attributes={"email_verified": True}, roles=roles, email="fixture@example.test")
    for roles, expected in [(("super-admin",), True), (("admin",), False), (("member",), False)]:
        email_catalog.queue_catalog_email_for_account(
            object(), key="new_device_sign_in", tenant_id="fixture-tenant", account=account(roles),
            event_id="sample-sign-in", action_url="https://app.pesaguard.co.ke/dashboard",
        )
        assert calls[-1]["admin_account"] is expected
        assert calls[-1]["action_url"] == (None if expected else "https://app.pesaguard.co.ke/dashboard")


def test_admin_fallback_mailers_do_not_link_to_tenant_app(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    monkeypatch.delenv("PESAGUARD_ADMIN_APP_URL", raising=False)
    captured = []
    monkeypatch.setattr(mailer, "_send", lambda **kwargs: captured.append(kwargs))
    mailer.send_new_login_detected_email(to="fixture@example.test", user_id="fixture",
        login_event_id="test", ip_address="Unknown", country="Unknown", device="Unknown", admin_account=True)
    mailer.send_credentials_changed_email(to="fixture@example.test", user_id="fixture", event_id="test",
        credential_label="Authenticator", admin_account=True)
    for item in captured:
        assert "PesaGuard Admin" in item["subject"]
        assert "https://admin.pesaguard.co.ke/forgot-password" in item["text"]
        assert 'href="https://admin.pesaguard.co.ke/forgot-password"' in item["markup"]
        assert 'href="https://app.pesaguard.co.ke/' not in item["markup"]
    assert captured[0]["subject"] != captured[1]["subject"]


def test_admin_account_email_change_destinations(monkeypatch):
    from importlib import import_module

    NotificationService = import_module(f"{mailer.__package__}.application.notification_service").NotificationService

    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    monkeypatch.delenv("PESAGUARD_ADMIN_APP_URL", raising=False)
    monkeypatch.setattr(import_module(f"{mailer.__package__}.email_catalog"),
                        "queue_security_in_app_notification", lambda *args, **kwargs: None)
    monkeypatch.setattr(NotificationService, "enqueue", lambda self, request: request)
    messages = []
    for recipient_role in ("previous", "new"):
        messages.append(mailer.queue_account_email_changed_email(
            object(), tenant_id="fixture", user_id="fixture", recipient="fixture@example.test",
            recipient_name="Fixture Operator", event_id="fixture-change",
            changed_at=datetime(2026, 12, 18, tzinfo=UTC), recipient_role=recipient_role,
            admin_account=True,
        ))
    for item in messages:
        assert "PesaGuard Admin account" in item.variables["subject"]
        assert "https://admin.pesaguard.co.ke/forgot-password" in item.variables["text"]
        assert 'href="https://admin.pesaguard.co.ke/forgot-password"' in item.variables["html"]
        assert 'href="https://app.pesaguard.co.ke/' not in item.variables["html"]
    assert "no longer the account's sign-in email" in messages[0].variables["text"]
    assert "changed to fixture@example.test" in messages[1].variables["text"]
