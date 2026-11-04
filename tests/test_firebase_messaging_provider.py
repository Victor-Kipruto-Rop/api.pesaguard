from __future__ import annotations

import sys
from types import ModuleType, SimpleNamespace

import pytest

from pesaguard_backend_pipeline.communications.core.enums import CommunicationChannel
from pesaguard_backend_pipeline.communications.core.exceptions import CommunicationError
from pesaguard_backend_pipeline.communications.core.interfaces import NotificationRequest
from pesaguard_backend_pipeline.communications.providers.firebase_messaging import FirebaseMessagingProvider


def test_push_provider_rejects_empty_or_wrong_channel_recipient():
    provider = FirebaseMessagingProvider()
    with pytest.raises(ValueError):
        provider.validate_recipient(CommunicationChannel.PUSH, " ")
    with pytest.raises(ValueError):
        provider.validate_recipient(CommunicationChannel.SMS, "user_123")


def test_push_provider_uses_explicit_tenant_user_and_event(monkeypatch):
    calls = {}
    session = SimpleNamespace(close=lambda: calls.setdefault("closed", True))

    push_module = ModuleType("pesaguard_backend_pipeline.communications.firebase_push")

    def send_user_push(db, **kwargs):
        calls["session"] = db
        calls.update(kwargs)
        return {"attempted": 1, "sent": 1, "invalid": 0}

    push_module.send_user_push = send_user_push
    push_module.FirebaseDeliveryError = RuntimeError
    app_module = ModuleType("pesaguard_backend_pipeline.app_4_advanced_features")
    app_module.SessionLocal = lambda: session
    monkeypatch.setitem(sys.modules, push_module.__name__, push_module)
    monkeypatch.setitem(sys.modules, app_module.__name__, app_module)

    request = NotificationRequest(
        tenant_id="tenant_a",
        recipient="user_a",
        message="A new M-Pesa transaction callback was received.",
        channel=CommunicationChannel.PUSH,
        idempotency_key="fcm:event_1:user_a",
        variables={"event_type": "transaction_received", "event_id": "event_1"},
    )
    result = FirebaseMessagingProvider().send(request)

    assert result.provider == "firebase_fcm"
    assert result.status == "accepted"
    assert calls["tenant_id"] == "tenant_a"
    assert calls["user_id"] == "user_a"
    assert calls["event_type"] == "transaction_received"
    assert calls["event_id"] == "event_1"
    assert calls["closed"] is True


def test_push_provider_rejects_unknown_event_without_retry(monkeypatch):
    push_module = ModuleType("pesaguard_backend_pipeline.communications.firebase_push")

    def send_user_push(*args, **kwargs):
        raise ValueError("Unsupported push event type")

    push_module.send_user_push = send_user_push
    push_module.FirebaseDeliveryError = RuntimeError
    app_module = ModuleType("pesaguard_backend_pipeline.app_4_advanced_features")
    app_module.SessionLocal = lambda: SimpleNamespace(close=lambda: None)
    monkeypatch.setitem(sys.modules, push_module.__name__, push_module)
    monkeypatch.setitem(sys.modules, app_module.__name__, app_module)

    request = NotificationRequest(
        tenant_id="tenant_a",
        recipient="user_a",
        message="Review PesaGuard.",
        channel=CommunicationChannel.PUSH,
        idempotency_key="fcm:event_2:user_a",
        variables={"event_type": "not_allowed", "event_id": "event_2"},
    )
    with pytest.raises(CommunicationError) as error:
        FirebaseMessagingProvider().send(request)
    assert error.value.code == "INVALID_PUSH_EVENT"
    assert error.value.retryable is False



def test_notification_event_requires_explicit_user_recipient_for_publication(caplog):
    from pesaguard_backend_pipeline.communications.events import (
        build_notification_event,
        publish_notification_event,
    )

    event = build_notification_event(
        "transaction.received",
        tenant_id="tenant_a",
        recipient="user_a",
        context={"trans_id": "redacted-reference"},
    )
    assert event["event_id"].startswith("evt_")
    assert event["recipient"] == "user_a"

    tenant_only = build_notification_event("transaction.received", tenant_id="tenant_a")
    assert publish_notification_event(tenant_only) is False



def test_publish_notification_event_marks_push_and_preserves_idempotency_key(monkeypatch):
    from pesaguard_backend_pipeline.communications.events import (
        build_notification_event,
        publish_notification_event,
    )

    sent = {}
    producer = SimpleNamespace(send=lambda topic, **kwargs: sent.update(topic=topic, **kwargs))
    producer_module = ModuleType("pesaguard_backend_pipeline.producer")
    producer_module._producer_manager = SimpleNamespace(get_producer=lambda: producer)
    monkeypatch.setitem(sys.modules, producer_module.__name__, producer_module)

    event = build_notification_event(
        "reconciliation.exception_created",
        tenant_id="tenant_a",
        recipient="user_a",
        event_id="recon_evt_123",
    )
    assert publish_notification_event(event) is True
    assert sent["value"]["delivery_channel"] == "push"
    assert sent["value"]["event_id"] == "recon_evt_123"
    assert sent["key"] == b"recon_evt_123"
