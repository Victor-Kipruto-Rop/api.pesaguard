from __future__ import annotations

import hashlib
import importlib.util
import hmac
import json
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from flask import Flask
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from pesaguard_backend_pipeline.models import Base
from pesaguard_backend_pipeline.communications.core.enums import CommunicationChannel, CommunicationPriority
from pesaguard_backend_pipeline.communications.core.interfaces import NotificationRequest
from pesaguard_backend_pipeline.communications.models import (
    CommunicationConversation,
    CommunicationConversationMessage,
    CommunicationWebhookEvent,
    CommunicationConsent,
    CommunicationNotification,
    CommunicationOutboxEntry,
    CommunicationSmsDevice,
)
from pesaguard_backend_pipeline.communications.providers.textbee import TextbeeProvider
from pesaguard_backend_pipeline.communications.application.notification_service import NotificationService
from pesaguard_backend_pipeline.communications.textbee_routes import (
    create_textbee_blueprint,
    verify_textbee_signature,
)


class FakeResponse:
    def __init__(self, status_code=200, body=None):
        self.status_code = status_code
        self._body = body or {"success": True, "data": {"smsBatchId": "batch-123"}}

    def json(self):
        return self._body


class FakeHTTP:
    def __init__(self, response=None, error=None):
        self.response = response or FakeResponse()
        self.error = error
        self.calls = []

    def post(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if self.error:
            raise self.error
        return self.response


def test_textbee_provider_normalizes_kenyan_number_and_uses_reply_device():
    http = FakeHTTP()
    provider = TextbeeProvider(api_key="test-key", http=http)
    result = provider.send(NotificationRequest(
        tenant_id="tenant-a",
        recipient="0712345678",
        message="Hello",
        idempotency_key="sms-1",
        variables={"deviceId": "device-1", "simSubscriptionId": 7},
    ))

    assert result.provider == "textbee"
    assert result.provider_message_id == "batch-123"
    assert result.status == "accepted"
    url, call = http.calls[0]
    assert url.endswith("/gateway/send-sms")
    assert call["headers"]["x-api-key"] == "test-key"
    assert call["json"] == {
        "recipients": ["+254712345678"],
        "message": "Hello",
        "deviceId": "device-1",
        "simSubscriptionId": 7,
    }


def test_textbee_provider_rejects_invalid_phone_number():
    provider = TextbeeProvider(api_key="test-key", http=FakeHTTP())
    with pytest.raises(Exception, match="E.164"):
        provider.validate_recipient(CommunicationChannel.SMS, "not-a-phone")


def test_textbee_provider_treats_rate_limit_as_retryable():
    from pesaguard_backend_pipeline.communications.core.exceptions import TransientCommunicationError

    provider = TextbeeProvider(
        api_key="test-key",
        http=FakeHTTP(response=FakeResponse(429, {"message": "rate limited"})),
    )
    with pytest.raises(TransientCommunicationError):
        provider.send(NotificationRequest(
            tenant_id="tenant-a", recipient="+254712345678",
            message="Hello", idempotency_key="sms-rate-limit",
        ))


def test_textbee_timestamped_signature_accepts_valid_and_rejects_tampered_body():
    secret = "a-secure-test-webhook-secret-at-least-20"
    timestamp = str(int(time.time()))
    body = b'{"webhookEvent":"MESSAGE_RECEIVED"}'
    digest = hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    verify_textbee_signature(body, f"t={timestamp},v1={digest}", secret, now=int(timestamp))
    with pytest.raises(ValueError, match="invalid"):
        verify_textbee_signature(body + b" ", f"t={timestamp},v1={digest}", secret, now=int(time.time()))


def test_textbee_signature_rejects_stale_timestamp():
    secret = "a-secure-test-webhook-secret-at-least-20"
    body = b'{}'
    timestamp = "1000"
    digest = hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    with pytest.raises(ValueError, match="outside"):
        verify_textbee_signature(body, f"t={timestamp},v1={digest}", secret, now=2000)


def test_inbound_help_sms_creates_conversation_and_queues_reply(monkeypatch):
    import pesaguard_backend_pipeline.communications.textbee_routes as routes

    class FakeProvider:
        name = "textbee"

        def validate_recipient(self, channel, recipient):
            return recipient

    monkeypatch.setattr(routes, "TextbeeProvider", lambda: FakeProvider())
    monkeypatch.setenv("TEXTBEE_WEBHOOK_SECRET", "a-secure-test-webhook-secret-at-least-20")

    engine = create_engine("sqlite://")
    import pesaguard_backend_pipeline.communications.models  # noqa: F401
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    session = factory()
    session.add(CommunicationSmsDevice(
        id="device-map-1", tenant_id="tenant-a", provider="textbee",
        provider_device_id="tb-device-1", inbox_number="+254700000001",
        enabled=1,
    ))
    session.commit()
    session.close()

    app = Flask(__name__)
    app.register_blueprint(create_textbee_blueprint(
        factory,
        require_auth_fn=lambda _permission: (lambda fn: fn),
        current_user_fn=lambda: SimpleNamespace(tenant_id="tenant-a", user_id="agent-1"),
    ))
    body = json.dumps({
        "smsId": "incoming-1",
        "message": "HELP",
        "deviceId": "tb-device-1",
        "webhookSubscriptionId": "sub-1",
        "webhookEvent": "MESSAGE_RECEIVED",
        "idempotencyKey": "event-1",
        "sender": "+254712345678",
        "receivedAt": "2026-11-13T10:00:00.000Z",
    }).encode()
    timestamp = str(int(time.time()))
    digest = hmac.new(
        b"a-secure-test-webhook-secret-at-least-20",
        timestamp.encode() + b"." + body,
        hashlib.sha256,
    ).hexdigest()

    response = app.test_client().post(
        "/webhooks/textbee",
        data=body,
        headers={"Content-Type": "application/json", "X-Textbee-Signature": f"t={timestamp},v1={digest}"},
    )

    assert response.status_code == 200
    session = factory()
    try:
        conversation = session.query(CommunicationConversation).one()
        assert conversation.tenant_id == "tenant-a"
        assert conversation.contact_phone == "+254712345678"
        assert conversation.automation_enabled == 1
        inbound = session.query(CommunicationConversationMessage).filter_by(direction="inbound").one()
        assert inbound.body == "HELP"
        outbound = session.query(CommunicationConversationMessage).filter_by(direction="outbound").one()
        assert "Reply STATUS" in outbound.body
        assert session.query(CommunicationNotification).count() == 1
        assert session.query(CommunicationOutboxEntry).count() == 1
    finally:
        session.close()
        engine.dispose()


def test_textbee_support_keyword_pauses_automation(monkeypatch):
    import pesaguard_backend_pipeline.communications.textbee_routes as routes

    class FakeProvider:
        name = "textbee"

        def validate_recipient(self, channel, recipient):
            return recipient

    monkeypatch.setattr(routes, "TextbeeProvider", lambda: FakeProvider())
    monkeypatch.setenv("TEXTBEE_WEBHOOK_SECRET", "a-secure-test-webhook-secret-at-least-20")

    engine = create_engine("sqlite://")
    import pesaguard_backend_pipeline.communications.models  # noqa: F401
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    session = factory()
    session.add(CommunicationSmsDevice(
        id="device-map-2", tenant_id="tenant-b", provider="textbee",
        provider_device_id="tb-device-2", inbox_number="+254700000002", enabled=1,
    ))
    session.commit()
    session.close()

    app = Flask(__name__)
    app.register_blueprint(create_textbee_blueprint(
        factory,
        require_auth_fn=lambda _permission: (lambda fn: fn),
        current_user_fn=lambda: SimpleNamespace(tenant_id="tenant-b", user_id="agent-2"),
    ))
    body = json.dumps({
        "smsId": "incoming-2", "message": "SUPPORT", "deviceId": "tb-device-2",
        "webhookSubscriptionId": "sub-1", "webhookEvent": "MESSAGE_RECEIVED",
        "idempotencyKey": "event-2", "sender": "+254712345679",
        "receivedAt": "2026-11-13T10:00:00.000Z",
    }).encode()
    timestamp = str(int(time.time()))
    digest = hmac.new(
        b"a-secure-test-webhook-secret-at-least-20",
        timestamp.encode() + b"." + body, hashlib.sha256,
    ).hexdigest()
    response = app.test_client().post(
        "/webhooks/textbee", data=body,
        headers={"Content-Type": "application/json", "X-Textbee-Signature": f"t={timestamp},v1={digest}"},
    )
    assert response.status_code == 200
    session = factory()
    try:
        conversation = session.query(CommunicationConversation).one()
        assert conversation.automation_enabled == 0
        assert conversation.status == "open"
    finally:
        session.close()
        engine.dispose()


def test_tenant_admin_can_register_default_textbee_device(monkeypatch):
    import pesaguard_backend_pipeline.communications.textbee_routes as routes

    monkeypatch.setenv("TEXTBEE_API_KEY", "test-textbee-api-key")
    monkeypatch.setattr(
        routes.requests,
        "get",
        lambda *args, **kwargs: FakeResponse(200, {"success": True, "data": {"_id": "tb-device-admin", "enabled": True, "receiveSMSEnabled": True}}),
    )
    engine = create_engine("sqlite://")
    import pesaguard_backend_pipeline.communications.models  # noqa: F401
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    app = Flask(__name__)
    app.register_blueprint(create_textbee_blueprint(
        factory,
        require_auth_fn=lambda _permission: (lambda fn: fn),
        current_user_fn=lambda: SimpleNamespace(tenant_id="tenant-a", user_id="admin-1"),
    ))
    response = app.test_client().post("/api/v1/communications/textbee/devices", json={
        "provider_device_id": "tb-device-admin",
        "inbox_number": "0712345678",
        "sim_subscription_id": 3,
        "is_default": True,
    })
    assert response.status_code == 201
    assert response.json["inbox_number"] == "+254712345678"
    assert response.json["is_default"] is True
    session = factory()
    try:
        device = session.query(CommunicationSmsDevice).one()
        assert device.tenant_id == "tenant-a"
        assert device.sim_subscription_id == 3
        assert device.is_default == 1
    finally:
        session.close()
        engine.dispose()


def test_agent_reply_queues_textbee_sms_and_pauses_automation(monkeypatch):
    import pesaguard_backend_pipeline.communications.textbee_routes as routes

    class FakeProvider:
        name = "textbee"

        def validate_recipient(self, channel, recipient):
            return recipient

    monkeypatch.setattr(routes, "TextbeeProvider", lambda: FakeProvider())
    engine = create_engine("sqlite://")
    import pesaguard_backend_pipeline.communications.models  # noqa: F401
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    session = factory()
    session.add(CommunicationSmsDevice(
        id="device-agent", tenant_id="tenant-a", provider="textbee",
        provider_device_id="tb-agent-device", inbox_number="+254700000010",
        enabled=1, is_default=1,
    ))
    session.add(CommunicationConversation(
        id="conversation-agent", tenant_id="tenant-a", device_id="device-agent",
        contact_phone="+254712345678", status="open", automation_enabled=1,
    ))
    session.commit()
    session.close()

    app = Flask(__name__)
    app.register_blueprint(create_textbee_blueprint(
        factory,
        require_auth_fn=lambda _permission: (lambda fn: fn),
        current_user_fn=lambda: SimpleNamespace(tenant_id="tenant-a", user_id="agent-7"),
    ))
    response = app.test_client().post(
        "/api/v1/communications/inbox/conversation-agent/reply",
        json={"message": "A support agent is reviewing your request."},
    )
    assert response.status_code == 202
    session = factory()
    try:
        conversation = session.query(CommunicationConversation).one()
        notification = session.query(CommunicationNotification).one()
        assert conversation.automation_enabled == 0
        assert conversation.status == "assigned"
        assert conversation.assigned_agent_id == "agent-7"
        assert notification.provider == "textbee"
        assert notification.recipient == "+254712345678"
        assert session.query(CommunicationOutboxEntry).count() == 1
    finally:
        session.close()
        engine.dispose()


def test_inbox_conversation_is_not_visible_to_another_tenant(monkeypatch):
    engine = create_engine("sqlite://")
    import pesaguard_backend_pipeline.communications.models  # noqa: F401
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    session = factory()
    session.add(CommunicationSmsDevice(
        id="device-private", tenant_id="tenant-a", provider="textbee",
        provider_device_id="tb-private", inbox_number="+254700000011",
        enabled=1, is_default=1,
    ))
    session.add(CommunicationConversation(
        id="conversation-private", tenant_id="tenant-a", device_id="device-private",
        contact_phone="+254712345678", status="open", automation_enabled=1,
    ))
    session.commit()
    session.close()

    app = Flask(__name__)
    app.register_blueprint(create_textbee_blueprint(
        factory,
        require_auth_fn=lambda _permission: (lambda fn: fn),
        current_user_fn=lambda: SimpleNamespace(tenant_id="tenant-b", user_id="agent-b"),
    ))
    response = app.test_client().get("/api/v1/communications/inbox/conversation-private")
    assert response.status_code == 404
    engine.dispose()


def test_textbee_sent_and_delivery_states_follow_notification_lifecycle():
    from pesaguard_backend_pipeline.communications.core.state_machine import transition

    assert transition("accepted", "sent") == "sent"
    assert transition("sent", "delivered") == "delivered"
    from pesaguard_backend_pipeline.communications.core.state_machine import InvalidNotificationTransition

    with pytest.raises(InvalidNotificationTransition):
        transition("delivered", "sent")


def test_send_sms_api_requires_a_tenant_mapped_textbee_device():
    from pesaguard_backend_pipeline.communications.routes import create_webhook_blueprint

    class FakeProvider:
        name = "textbee"

        def validate_recipient(self, channel, recipient):
            return recipient

    engine = create_engine("sqlite://")
    import pesaguard_backend_pipeline.communications.models  # noqa: F401
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    app = Flask(__name__)
    app.register_blueprint(create_webhook_blueprint(
        factory,
        provider_factory=lambda: FakeProvider(),
        require_auth_fn=lambda _permission: (lambda fn: fn),
        current_user_fn=lambda: SimpleNamespace(tenant_id="tenant-a", user_id="sender-1"),
    ))
    response = app.test_client().post("/api/v1/communications/sms", json={
        "recipient": "+254712345678",
        "message": "Test",
        "idempotency_key": "textbee-no-device",
    })
    assert response.status_code == 409
    session = factory()
    try:
        assert session.query(CommunicationNotification).count() == 0
        assert session.query(CommunicationOutboxEntry).count() == 0
    finally:
        session.close()
        engine.dispose()


def test_send_sms_api_queues_using_tenant_default_textbee_device():
    from pesaguard_backend_pipeline.communications.routes import create_webhook_blueprint

    class FakeProvider:
        name = "textbee"

        def validate_recipient(self, channel, recipient):
            return recipient

    engine = create_engine("sqlite://")
    import pesaguard_backend_pipeline.communications.models  # noqa: F401
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    session = factory()
    session.add(CommunicationSmsDevice(
        id="device-send", tenant_id="tenant-a", provider="textbee",
        provider_device_id="tb-send-device", inbox_number="+254700000012",
        sim_subscription_id=5, enabled=1, is_default=1,
    ))
    session.commit()
    session.close()

    app = Flask(__name__)
    app.register_blueprint(create_webhook_blueprint(
        factory,
        provider_factory=lambda: FakeProvider(),
        require_auth_fn=lambda _permission: (lambda fn: fn),
        current_user_fn=lambda: SimpleNamespace(tenant_id="tenant-a", user_id="sender-1"),
    ))
    response = app.test_client().post("/api/v1/communications/sms", json={
        "recipient": "+254712345678",
        "message": "PesaGuard SMS test",
        "idempotency_key": "textbee-default-device-send",
    })
    assert response.status_code == 202
    session = factory()
    try:
        notification = session.query(CommunicationNotification).one()
        assert notification.provider == "textbee"
        assert notification.metadata_json["deviceId"] == "tb-send-device"
        assert notification.metadata_json["simSubscriptionId"] == 5
        assert session.query(CommunicationOutboxEntry).count() == 1
    finally:
        session.close()
        engine.dispose()


def test_textbee_history_sweep_recovers_missed_inbound_sms(monkeypatch):
    import pesaguard_backend_pipeline.communications.textbee_polling as polling

    monkeypatch.setenv("TEXTBEE_API_KEY", "test-textbee-api-key")
    replies = []
    monkeypatch.setattr(
        polling,
        "_enqueue_textbee_reply",
        lambda *args, **kwargs: replies.append(kwargs.get("message")),
    )
    monkeypatch.setattr(
        polling.requests,
        "get",
        lambda *args, **kwargs: FakeResponse(200, {
            "data": [{
                "_id": "sms-polled-1",
                "direction": "received",
                "sender": "+254712345678",
                "message": "HELP",
                "receivedAt": "2026-11-13T10:00:00.000Z",
                "createdAt": "2026-11-13T10:00:00.000Z",
            }],
            "meta": {"totalPages": 1},
        }),
    )

    engine = create_engine("sqlite://")
    import pesaguard_backend_pipeline.communications.models  # noqa: F401
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    session = factory()
    device = CommunicationSmsDevice(
        id="device-poll", tenant_id="tenant-poll", provider="textbee",
        provider_device_id="tb-poll-device", inbox_number="+254700000020",
        enabled=1, is_default=1,
    )
    session.add(device)
    session.commit()

    now = datetime.now(timezone.utc)
    recovered = polling.sweep_textbee_message_history(session, now=now)
    assert recovered == 1
    conversation = session.query(CommunicationConversation).one()
    message = session.query(CommunicationConversationMessage).filter_by(direction="inbound").one()
    assert conversation.contact_phone == "+254712345678"
    assert message.provider_message_id == "sms-polled-1"
    assert message.body == "HELP"
    assert replies and "Reply STATUS" in replies[0]
    assert device.last_history_sweep_at is not None

    # A second sweep inside the configured 24-hour window does not poll again.
    monkeypatch.setattr(
        polling.requests,
        "get",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("unexpected repeat poll")),
    )
    assert polling.sweep_textbee_message_history(
        session, now=now + timedelta(hours=1)
    ) == 0
    session.close()
    engine.dispose()


def test_sms_provider_factory_selects_textbee_only_when_configured(monkeypatch):
    from pesaguard_backend_pipeline.communications.providers.factory import build_sms_provider

    monkeypatch.setenv("PESAGUARD_SMS_PROVIDER", "textbee")
    monkeypatch.setenv("TEXTBEE_API_KEY", "test-textbee-api-key")
    provider = build_sms_provider()
    assert provider.name == "textbee"


def test_communications_console_exposes_sms_send_and_two_way_inbox():
    pipeline = Path(__file__).resolve().parents[1]
    html = (pipeline / "frontend" / "communications" / "index.html").read_text(encoding="utf-8")
    script = (pipeline / "frontend" / "communications" / "app.js").read_text(encoding="utf-8")
    dashboard_app = (pipeline / "api" / "dashboard_app.py").read_text(encoding="utf-8")

    assert 'id="send-sms"' in html
    assert 'id="register-device-form"' in html
    assert 'id="inbox-panel"' in html
    assert 'id="reply-form"' in html
    assert "/api/v1/communications/sms" in script
    assert "/api/v1/communications/inbox" in script
    assert "/api/v1/communications/textbee/devices" in script
    assert '@app.get("/communications/")' in dashboard_app


def test_stop_command_blocks_marketing_sms_but_not_transactional_sms(monkeypatch):
    from pesaguard_backend_pipeline.communications.textbee_routes import _automated_reply

    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    session = factory()
    device = CommunicationSmsDevice(
        id="device-stop", tenant_id="tenant-stop", provider="textbee",
        provider_device_id="tb-stop", inbox_number="+254700000020",
        enabled=1, is_default=1,
    )
    conversation = CommunicationConversation(
        id="conversation-stop", tenant_id="tenant-stop", device_id="device-stop",
        contact_phone="+254712345678", status="open", automation_enabled=1,
    )
    session.add_all([device, conversation])
    session.commit()

    reply = _automated_reply(
        session, tenant_id="tenant-stop", device=device, conversation=conversation,
        sender="+254712345678", body="STOP", message_id="stop-1",
    )
    assert "opted out of marketing SMS" in reply
    consent = session.query(CommunicationConsent).filter_by(
        tenant_id="tenant-stop", recipient="+254712345678", channel="sms"
    ).one()
    assert consent.granted == 0
    assert consent.purpose == "marketing"

    provider = TextbeeProvider(api_key="test-key", http=FakeHTTP())
    marketing = NotificationRequest(
        tenant_id="tenant-stop", recipient="+254712345678", message="Offer",
        channel=CommunicationChannel.SMS, priority=CommunicationPriority.NORMAL,
        idempotency_key="marketing-after-stop", variables={"purpose": "marketing"},
    )
    with pytest.raises(ValueError, match="marketing consent is required"):
        NotificationService(session, provider).enqueue(marketing)

    # Essential transactional messages remain eligible after a marketing opt-out.
    transactional = NotificationRequest(
        tenant_id="tenant-stop", recipient="+254712345678", message="Security alert",
        channel=CommunicationChannel.SMS, priority=CommunicationPriority.CRITICAL,
        idempotency_key="transactional-after-stop", variables={"purpose": "transactional"},
    )
    queued = NotificationService(session, provider).enqueue(transactional)
    assert queued.status == "queued"
    session.close()
    engine.dispose()


def _signed_textbee_request(client, secret, payload):
    raw = json.dumps(payload).encode("utf-8")
    timestamp = str(int(time.time()))
    signature = hmac.new(
        secret.encode("utf-8"), timestamp.encode() + b"." + raw, hashlib.sha256
    ).hexdigest()
    return client.post(
        "/webhooks/textbee",
        data=raw,
        headers={
            "Content-Type": "application/json",
            "X-Textbee-Signature": f"t={timestamp},v1={signature}",
        },
    )


def test_unmapped_textbee_device_is_persisted_and_returns_retryable_503(monkeypatch):
    secret = "textbee-test-webhook-secret-at-least-20"
    monkeypatch.setenv("TEXTBEE_WEBHOOK_SECRET", secret)
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    app = Flask(__name__)
    app.register_blueprint(create_textbee_blueprint(
        factory,
        require_auth_fn=lambda _permission: (lambda fn: fn),
        current_user_fn=lambda: SimpleNamespace(tenant_id="tenant-a", user_id="agent-a"),
    ))
    payload = {
        "smsId": "incoming-unmapped",
        "message": "HELP",
        "deviceId": "textbee-device-not-registered",
        "webhookSubscriptionId": "subscription-1",
        "webhookEvent": "MESSAGE_RECEIVED",
        "idempotencyKey": "unmapped-event-1",
        "sender": "+254712345678",
        "receivedAt": "2026-11-13T10:00:00.000Z",
    }
    response = _signed_textbee_request(app.test_client(), secret, payload)
    assert response.status_code == 503
    session = factory()
    try:
        event = session.query(CommunicationWebhookEvent).one()
        assert event.processing_status == "unprocessed"
        assert event.status == "unmatched"
        assert event.tenant_id is None
    finally:
        session.close()
        engine.dispose()


def test_textbee_auto_reply_queue_failure_is_retryable_and_rolls_back(monkeypatch):
    import pesaguard_backend_pipeline.communications.textbee_routes as routes

    secret = "textbee-test-webhook-secret-at-least-20"
    monkeypatch.setenv("TEXTBEE_WEBHOOK_SECRET", secret)
    monkeypatch.setattr(
        routes, "_enqueue_textbee_reply",
        lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("outbox unavailable")),
    )
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    session = factory()
    session.add(CommunicationSmsDevice(
        id="device-retry", tenant_id="tenant-retry", provider="textbee",
        provider_device_id="tb-retry", inbox_number="+254700000099", enabled=1,
    ))
    session.commit()
    session.close()
    app = Flask(__name__)
    app.register_blueprint(create_textbee_blueprint(
        factory,
        require_auth_fn=lambda _permission: (lambda fn: fn),
        current_user_fn=lambda: SimpleNamespace(tenant_id="tenant-retry", user_id="agent-retry"),
    ))
    payload = {
        "smsId": "incoming-retry",
        "message": "HELP",
        "deviceId": "tb-retry",
        "webhookSubscriptionId": "subscription-1",
        "webhookEvent": "MESSAGE_RECEIVED",
        "idempotencyKey": "retry-event-1",
        "sender": "+254712345679",
        "receivedAt": "2026-11-13T10:00:00.000Z",
    }
    response = _signed_textbee_request(app.test_client(), secret, payload)
    assert response.status_code == 500
    session = factory()
    try:
        assert session.query(CommunicationWebhookEvent).count() == 0
        assert session.query(CommunicationConversation).count() == 0
        assert session.query(CommunicationConversationMessage).count() == 0
    finally:
        session.close()
        engine.dispose()


def test_webhook_body_limit_check_preserves_raw_body_for_signature_verification():
    from flask import request
    from pesaguard_backend_pipeline.security_helpers import is_payload_within_limit

    app = Flask(__name__)
    raw_body = b'{"webhookEvent":"MESSAGE_RECEIVED"}'
    with app.test_request_context("/webhooks/textbee", method="POST", data=raw_body):
        request.environ.pop("CONTENT_LENGTH", None)
        assert is_payload_within_limit(request, max_body_bytes=1024)
        assert request.get_data(cache=False) == raw_body


def test_textbee_history_sweep_uses_cursor_pagination(monkeypatch):
    import pesaguard_backend_pipeline.communications.textbee_polling as polling

    monkeypatch.setenv("TEXTBEE_API_KEY", "test-textbee-api-key")
    monkeypatch.setattr(polling, "_enqueue_textbee_reply", lambda *args, **kwargs: None)
    calls = []
    pages = [
        {
            "data": [{
                "_id": "cursor-sms-1", "direction": "received",
                "sender": "+254712345681", "message": "Hello",
                "receivedAt": "2026-11-13T10:00:00.000Z",
            }],
            "meta": {"hasMore": True, "nextCursor": "cursor-page-2"},
        },
        {
            "data": [{
                "_id": "cursor-sms-2", "direction": "received",
                "sender": "+254712345682", "message": "Need help",
                "receivedAt": "2026-11-13T10:01:00.000Z",
            }],
            "meta": {"hasMore": False, "nextCursor": None},
        },
    ]

    def fake_get(url, *, headers, params, timeout):
        calls.append({"url": url, "params": dict(params), "timeout": timeout})
        index = 1 if "cursor" in params else 0
        return FakeResponse(200, pages[index])

    monkeypatch.setattr(polling.requests, "get", fake_get)
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    session = factory()
    session.add(CommunicationSmsDevice(
        id="device-cursor", tenant_id="tenant-cursor", provider="textbee",
        provider_device_id="tb-cursor", inbox_number="+254700000021",
        enabled=1, is_default=1,
    ))
    session.commit()

    assert polling.sweep_textbee_message_history(session) == 2
    assert len(calls) == 2
    assert calls[1]["params"]["cursor"] == "cursor-page-2"
    assert "page" not in calls[1]["params"]
    messages = session.query(CommunicationConversationMessage).filter_by(direction="inbound").all()
    assert {message.provider_message_id for message in messages} == {"cursor-sms-1", "cursor-sms-2"}
    device = session.query(CommunicationSmsDevice).one()
    assert device.last_history_sweep_at is not None
    session.close()
    engine.dispose()



def test_stop_and_start_consent_commands_work_when_automation_is_paused():
    from pesaguard_backend_pipeline.communications.textbee_routes import _automated_reply

    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    session = factory()
    device = CommunicationSmsDevice(
        id="device-consent-paused", tenant_id="tenant-consent", provider="textbee",
        provider_device_id="tb-consent-paused", inbox_number="+254700000030",
        enabled=1, is_default=1,
    )
    conversation = CommunicationConversation(
        id="conversation-consent-paused", tenant_id="tenant-consent",
        device_id=device.id, contact_phone="+254712345670",
        status="open", automation_enabled=0,
    )
    session.add_all([device, conversation])
    session.commit()

    stopped = _automated_reply(
        session, tenant_id="tenant-consent", device=device, conversation=conversation,
        sender=conversation.contact_phone, body="STOP", message_id="stop-paused",
    )
    assert stopped and "opted out" in stopped
    consent = session.query(CommunicationConsent).filter_by(
        tenant_id="tenant-consent", recipient=conversation.contact_phone, channel="sms"
    ).one()
    assert consent.granted == 0

    started = _automated_reply(
        session, tenant_id="tenant-consent", device=device, conversation=conversation,
        sender=conversation.contact_phone, body="START", message_id="start-paused",
    )
    assert started and "opted in" in started
    assert consent.granted == 1
    assert consent.source == "textbee_start"
    session.close()
    engine.dispose()


def test_textbee_history_sweep_rolls_back_inbound_when_auto_reply_enqueue_fails(monkeypatch):
    import pesaguard_backend_pipeline.communications.textbee_polling as polling

    monkeypatch.setenv("TEXTBEE_API_KEY", "test-textbee-api-key")
    monkeypatch.setattr(
        polling.requests,
        "get",
        lambda *args, **kwargs: FakeResponse(200, {
            "data": [{
                "_id": "sms-reply-retry",
                "direction": "received",
                "sender": "+254712345678",
                "message": "HELP",
                "receivedAt": "2026-11-13T10:00:00.000Z",
            }],
            "meta": {"hasMore": False},
        }),
    )
    monkeypatch.setattr(
        polling,
        "_enqueue_textbee_reply",
        lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("outbox unavailable")),
    )
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    session = factory()
    session.add(CommunicationSmsDevice(
        id="device-poll-retry", tenant_id="tenant-poll-retry", provider="textbee",
        provider_device_id="tb-poll-retry", inbox_number="+254700000022",
        enabled=1, is_default=1,
    ))
    session.commit()

    assert polling.sweep_textbee_message_history(session) == 0
    assert session.query(CommunicationConversationMessage).filter_by(direction="inbound").count() == 0
    device = session.query(CommunicationSmsDevice).one()
    assert device.last_history_sweep_at is None
    session.close()
    engine.dispose()


def test_textbee_webhook_setup_script_creates_and_reconciles_subscription(monkeypatch):
    script_path = Path(__file__).resolve().parents[2] / "scripts" / "setup_textbee_webhook.py"
    spec = importlib.util.spec_from_file_location("setup_textbee_webhook", script_path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)

    monkeypatch.setenv("TEXTBEE_API_KEY", "api-key-for-tests")
    monkeypatch.setenv("TEXTBEE_WEBHOOK_SECRET", "test-webhook-secret-long-enough")
    monkeypatch.setenv("TEXTBEE_WEBHOOK_URL", "https://api.example.test/webhooks/textbee")
    calls = []
    subscriptions = []

    class Response:
        def __init__(self, status_code, body):
            self.status_code = status_code
            self._body = body

        def json(self):
            return self._body

    class FakeHTTP:
        def get(self, url, **kwargs):
            calls.append(("GET", url, kwargs))
            return Response(200, {"data": list(subscriptions)})

        def post(self, url, **kwargs):
            calls.append(("POST", url, kwargs))
            subscriptions.append({
                "_id": "subscription-1",
                "deliveryUrl": kwargs["json"]["deliveryUrl"],
                "events": kwargs["json"]["events"],
                "signingSecret": kwargs["json"]["signingSecret"],
                "isActive": True,
            })
            return Response(201, {"data": {"_id": "subscription-1"}})

        def patch(self, url, **kwargs):
            calls.append(("PATCH", url, kwargs))
            subscriptions[0].update(kwargs["json"])
            return Response(200, {"data": {"_id": "subscription-1"}})

    http = FakeHTTP()
    assert module.main(http) == 0
    assert calls[-1][0] == "POST"
    assert module.main(http) == 0
    assert calls[-1][0] == "GET"
    monkeypatch.setenv("TEXTBEE_WEBHOOK_SECRET", "rotated-webhook-secret-long-enough")
    assert module.main(http) == 0
    assert calls[-1][0] == "PATCH"
    assert subscriptions[0]["signingSecret"] == "rotated-webhook-secret-long-enough"
    assert "rotated-webhook-secret-long-enough" not in str(calls[-1][2].get("headers", {}))
