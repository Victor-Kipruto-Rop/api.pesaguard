"""Exact marketing inventory, with a local synthetic Resend endpoint."""

from datetime import timedelta
from types import SimpleNamespace
from urllib.parse import urlsplit
from uuid import uuid4

import pytest
from flask import Flask
import requests
import smtplib

from pesaguard_backend_pipeline.communications import lifecycle, mailer, worker
from pesaguard_backend_pipeline.communications.application.notification_service import NotificationService
from pesaguard_backend_pipeline.communications.campaigns import enqueue_due_campaign
from pesaguard_backend_pipeline.communications.core.enums import CommunicationChannel
from pesaguard_backend_pipeline.communications.core.exceptions import PermanentCommunicationError
from pesaguard_backend_pipeline.communications.core.interfaces import NotificationRequest
from pesaguard_backend_pipeline.communications.lifecycle_routes import create_lifecycle_blueprint
from pesaguard_backend_pipeline.communications.marketing_email import UNSUBSCRIBE_LABEL
from pesaguard_backend_pipeline.communications.models import (
    CommunicationCampaign, CommunicationConsent, CommunicationNotification, CommunicationOutboxEntry, CommunicationTemplate,
)
from pesaguard_backend_pipeline.communications.outbox import enqueue_notification
from pesaguard_backend_pipeline.communications.providers.email import CentralizedTransactionalEmailProvider
from pesaguard_backend_pipeline.communications.providers.resend import ResendEmailProvider
from pesaguard_backend_pipeline.communications.providers.smtp import SMTPEmailProvider
from pesaguard_backend_pipeline.models import UserAccount
from test_lifecycle_reminders import NOW, notifications, seed, sessions


@pytest.fixture
def transport(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "staging")
    monkeypatch.setenv("PESAGUARD_LIFECYCLE_API_ORIGIN", "https://api.staging.pesaguard.co.ke")
    monkeypatch.setenv("PESAGUARD_LIFECYCLE_REMINDERS_ENABLED", "true")
    monkeypatch.setenv("RESEND_API_KEY", "re_fixture_transport")
    monkeypatch.delenv("PESAGUARD_EMAIL_DIAGNOSTIC_PROVIDER", raising=False)
    captures = []

    def post(url, **kwargs):
        assert url == "https://api.resend.com/emails"
        captures.append(kwargs)
        return SimpleNamespace(status_code=200, json=lambda: {"id": "fixture-accepted"})

    # Both supported module namespaces use this exact requests transport object.
    monkeypatch.setattr(requests, "post", post)
    monkeypatch.setattr(smtplib, "SMTP", lambda *args, **kwargs: pytest.fail("SMTP is not a marketing fallback"))
    monkeypatch.setattr(smtplib, "SMTP_SSL", lambda *args, **kwargs: pytest.fail("SMTP is not a marketing fallback"))
    return captures


def _campaign(session, account, *, audience=None, consent="marketing", granted=1):
    suffix = uuid4().hex[:10]
    template = CommunicationTemplate(
        id=f"template-{suffix}", tenant_id=account.tenant_id, slug=f"campaign-{suffix}",
        channel="email", body="Opted-in product news <example>.", status="approved",
    )
    session.add(template)
    row = CommunicationCampaign(
        id=f"campaign-{suffix}", tenant_id=account.tenant_id, name="Fixture campaign",
        template_id=template.id, channel="email", status="queued",
        audience=audience if audience is not None else [{
            "recipient": account.email.upper(), "subject": "Injected subject",
            "html": "<a href='https://example.test'>Injected HTML</a>",
            "headers": {"List-Unsubscribe": "<https://example.test>"},
        }],
    )
    session.add(row)
    if consent is not None:
        session.add(CommunicationConsent(
            id=f"consent-{suffix}", tenant_id=account.tenant_id, recipient=account.email,
            channel="email", purpose=consent, granted=granted,
        ))
    session.commit()
    return row


def _sent_payload(captures):
    item, = captures
    payload = item["json"]
    headers = payload["headers"]
    unsubscribe = headers["List-Unsubscribe"][1:-1]
    assert headers["List-Unsubscribe-Post"] == "List-Unsubscribe=One-Click"
    assert unsubscribe.startswith("https://api.staging.pesaguard.co.ke/auth/email/marketing/unsubscribe?")
    assert f"{UNSUBSCRIBE_LABEL}: {unsubscribe}" in payload["text"].splitlines()
    assert f'>{UNSUBSCRIBE_LABEL}</a>' in payload["html"] and 'bgcolor="#15392d"' in payload["html"]
    assert payload["html"].count(UNSUBSCRIBE_LABEL) == 1
    assert "user@example.test" not in unsubscribe
    assert "example.test" not in payload["html"]
    return unsubscribe


@pytest.mark.parametrize(("template", "consent", "idle"), [
    ("getting_started", 8, 1), ("inactive_30", 91, 32), ("inactive_60", 91, 62),
])
def test_all_lifecycle_marketing_sends_have_signed_button_text_and_wire_headers(sessions, transport, template, consent, idle):
    with sessions() as session:
        seed(session, consent=consent, idle=idle)
        assert lifecycle.enqueue_due_lifecycle_reminders(session, now=NOW)[0] == 1
        notification, = notifications(session)
        assert notification.template_id == f"lifecycle.{template}"
        session.commit()
        assert worker.process_outbox_once(session, publish_events=False) == 1
        assert notification.status == "accepted"
        assert transport[0]["headers"]["Idempotency-Key"] == notification.idempotency_key
        _sent_payload(transport)


def test_email_campaign_uses_same_opt_out_and_ignores_audience_transport_overrides(sessions, transport):
    with sessions() as session:
        user, _ = seed(session, consent=90)
        campaign = _campaign(session, user)
        service = NotificationService(session, CentralizedTransactionalEmailProvider())
        assert enqueue_due_campaign(session, campaign, service, now=NOW) == 1
        row, = notifications(session)
        assert row.correlation_id == user.id and row.recipient == user.email
        session.commit()
        assert worker.process_outbox_once(session, publish_events=False) == 1
        assert row.status == "accepted"
        url = _sent_payload(transport)
        assert "&lt;example&gt;" in transport[0]["json"]["html"]
        assert "Injected" not in str(transport[0]["json"])
    app = Flask(__name__)
    app.register_blueprint(create_lifecycle_blueprint(sessions, lambda: lambda fn: fn))
    client = app.test_client()
    parsed = urlsplit(url)
    path = parsed.path + "?" + parsed.query
    assert client.get(path).status_code == 200  # Link scanners do not mutate consent.
    with sessions() as session:
        assert lifecycle.subscribed(session.get(UserAccount, "user"))
    assert client.post(path, data={"List-Unsubscribe": "One-Click"}, content_type="multipart/form-data").status_code == 200
    with sessions() as session:
        assert not lifecycle.subscribed(session.get(UserAccount, "user"))


@pytest.mark.parametrize("state", ["no_opt_in", "no_campaign_consent", "transactional_consent",
                                  "duplicate_audience", "suspended", "unverified", "http_unsubscribe"])
def test_campaign_fails_closed_before_queue_when_audience_or_link_is_not_eligible(sessions, transport, monkeypatch, state):
    with sessions() as session:
        account, org = seed(session, consent=None if state == "no_opt_in" else 90)
        if state == "suspended":
            org.status = "suspended"
        if state == "unverified":
            account.attributes = {**account.attributes, "email_verified": False}
        row = _campaign(session, account, consent=None if state == "no_campaign_consent" else
                        "transactional" if state == "transactional_consent" else "marketing",
                        audience=[account.email, account.email.upper()] if state == "duplicate_audience" else None)
        if state == "http_unsubscribe":
            monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "test")
            monkeypatch.setenv("PESAGUARD_LIFECYCLE_API_ORIGIN", "http://localhost:5001")
        enqueue_due_campaign(session, row, NotificationService(session, CentralizedTransactionalEmailProvider()), now=NOW)
        assert notifications(session) == []
        assert transport == []


@pytest.mark.parametrize("stop", ["unsubscribed", "reopted_in", "campaign_consent_revoked", "paused",
                                 "template_revoked", "legacy_no_button", "forged_destination", "misclassified"])
def test_campaign_is_revalidated_after_queue_before_delivery(sessions, transport, stop):
    with sessions() as session:
        account, _ = seed(session, consent=90)
        campaign = _campaign(session, account)
        enqueue_due_campaign(session, campaign, NotificationService(session, CentralizedTransactionalEmailProvider()), now=NOW)
        note, = notifications(session)
        session.commit()
        if stop in {"unsubscribed", "reopted_in"}:
            lifecycle.change_preference(account, False, NOW)
            if stop == "reopted_in":
                lifecycle.change_preference(account, True, NOW + timedelta(seconds=1))
        if stop == "campaign_consent_revoked":
            session.query(CommunicationConsent).one().granted = 0
        if stop == "paused":
            campaign.status = "paused"
        if stop == "template_revoked":
            session.get(CommunicationTemplate, campaign.template_id).status = "draft"
        if stop == "legacy_no_button":
            note.metadata_json = {**note.metadata_json, "html": "<p>Old wording without the control</p>"}
        if stop == "forged_destination":
            note.metadata_json = {**note.metadata_json, "lifecycle_unsubscribe": "https://example.test/unsubscribe"}
        if stop == "misclassified":
            note.metadata_json = {**note.metadata_json, "purpose": "transactional"}
        session.commit()
        assert worker.process_outbox_once(session, publish_events=False) == 1
        assert note.status == "cancelled"
        assert transport == []


def test_legacy_marketing_row_never_dispatches_without_a_validated_envelope(sessions, transport):
    with sessions() as session:
        user, _ = seed(session, consent=90)
        row = CommunicationNotification(
            id="legacy-optional", tenant_id=user.tenant_id, recipient=user.email, channel="email", priority="normal",
            message="Old queued campaign", status="queued", provider="resend", idempotency_key="legacy-row",
            metadata_json={"purpose": "marketing", "campaign_id": "old-campaign"},
        )
        session.add(row)
        session.flush()
        enqueue_notification(session, row)
        session.commit()
        worker.process_outbox_once(session, publish_events=False)
        assert row.status == "cancelled" and transport == []


def test_marketing_cannot_send_directly_or_downgrade_to_transactional_smtp(sessions, transport):
    request = NotificationRequest(
        tenant_id="fixture", recipient="example@example.test", message="fixture copy", channel=CommunicationChannel.EMAIL,
        idempotency_key="fixture-key", variables={"purpose": "mArKeTiNg", "subject": "test", "html": "<p>Old</p>"},
    )
    provider = CentralizedTransactionalEmailProvider()
    with sessions() as session:
        with pytest.raises(ValueError, match="outbox"):
            NotificationService(session, provider).send(request)
    with pytest.raises(PermanentCommunicationError, match="unsubscribe"):
        provider.send(request)
    with pytest.raises(PermanentCommunicationError, match="unsubscribe"):
        ResendEmailProvider(api_key="re_fixture_transport")._send(request)
    with pytest.raises(PermanentCommunicationError, match="transactional SMTP"):
        SMTPEmailProvider.__new__(SMTPEmailProvider)._send(request)
    result = mailer.send_transactional_email(to=request.recipient, subject="test", text="test",
                                             markup="<p>test</p>", template_type="marketing", idempotency_key="fixture-key")
    assert result.error_code == "MARKETING_UNSUBSCRIBE_REQUIRED"
    assert transport == []


def test_security_and_operational_messages_do_not_get_marketing_button_or_headers(sessions, transport):
    with sessions() as session:
        user, _ = seed(session, consent=None)
        service = NotificationService(session, CentralizedTransactionalEmailProvider())
        for purpose in ("NEW_LOGIN_DETECTED", "public_contact_acknowledgement", "ACCOUNT_NOTICE"):
            service.enqueue(NotificationRequest(
                tenant_id=user.tenant_id, recipient=user.email, message="Account information",
                channel=CommunicationChannel.EMAIL, idempotency_key=f"fixture/{purpose}",
                variables={"purpose": purpose, "subject": "Service information", "html": "<p>Service information.</p>"},
            ))
        session.commit()
        assert worker.process_outbox_once(session, publish_events=False) == 3
    assert len(transport) == 3
    for message in transport:
        payload = message["json"]
        assert "List-Unsubscribe" not in payload.get("headers", {})
        assert UNSUBSCRIBE_LABEL not in payload["html"]
        assert UNSUBSCRIBE_LABEL not in payload["text"]


def test_failed_resend_marketing_never_falls_back_to_smtp(sessions, transport, monkeypatch):
    def rejected(url, **kwargs):
        assert url == "https://api.resend.com/emails"
        transport.append(kwargs)
        return SimpleNamespace(status_code=503, json=lambda: {"message": "synthetic unavailable"}, text="Unavailable")

    monkeypatch.setattr(requests, "post", rejected)
    with sessions() as session:
        user, _ = seed(session, consent=90)
        assert lifecycle.enqueue_due_lifecycle_reminders(session, now=NOW)[0] == 1
        session.commit()
        assert worker.process_outbox_once(session, publish_events=False) == 1
        assert notifications(session)[0].status == "retrying"
        assert len(transport) == 1
        lifecycle.change_preference(user, False, NOW)
        session.query(CommunicationOutboxEntry).one().available_at = NOW - timedelta(minutes=1)
        session.commit()
        assert worker.process_outbox_once(session, publish_events=False) == 1
        assert notifications(session)[0].status == "cancelled"
        assert len(transport) == 1


@pytest.mark.parametrize("marketing_fields", [
    {"purpose": "marketing"},
    {"variables": {"purpose": "NEWSLETTER"}},
    {"template_id": "marketing.example"},
    {"variables": {"campaign_id": "forged"}},
])
def test_transactional_api_cannot_relabel_a_declared_marketing_send(sessions, transport, marketing_fields):
    from pesaguard_backend_pipeline.communications.routes import create_webhook_blueprint

    app = Flask(__name__)
    app.register_blueprint(create_webhook_blueprint(
        sessions, require_auth_fn=lambda _permission: lambda view: view,
        current_user_fn=lambda: SimpleNamespace(tenant_id="tenant"),
        email_provider_factory=lambda: pytest.fail("reject declared marketing before resolving a provider"),
    ))
    response = app.test_client().post("/api/v1/communications/email", json={
        "recipient": "fixture@example.test", "message": "An optional product update.",
        "idempotency_key": "test-app-email", **marketing_fields,
    })
    assert response.status_code == 400
    assert response.json["error"]["code"] == "MARKETING_REQUIRES_CAMPAIGN"
    with sessions() as session:
        assert notifications(session) == []
    assert transport == []
