import importlib
import sys
import types

import pytest


def test_notification_event_queue_preserves_rq_contract(monkeypatch):
    event_queue = importlib.import_module(
        "pesaguard.workers.notifications.event_queue"
    )
    tasks = importlib.import_module("pesaguard.workers.rq_tasks")
    captured = {}

    class FakeRetry:
        def __init__(self, *, max, interval):
            self.max = max
            self.interval = interval

    class FakeQueue:
        name = "notification_events"

        def __init__(self, *, name, connection):
            self.name = name
            captured["queue_name"] = name
            captured["connection"] = connection

        def enqueue(self, function, event, **kwargs):
            captured["function"] = function
            captured["event"] = event
            captured["kwargs"] = kwargs
            return types.SimpleNamespace(id="notification-job-1")

    redis_module = types.ModuleType("redis")
    rq_module = types.ModuleType("rq")
    rq_module.Queue = FakeQueue
    rq_module.Retry = FakeRetry
    monkeypatch.setitem(sys.modules, "redis", redis_module)
    monkeypatch.setitem(sys.modules, "rq", rq_module)
    monkeypatch.setattr(event_queue, "create_redis_client", lambda url: ("redis", url))
    monkeypatch.setattr(tasks, "REDIS_URL", "redis://test/0")
    failure_handler = lambda *_args: None
    monkeypatch.setattr(tasks, "handle_job_failure", failure_handler)
    monkeypatch.setenv("NOTIFICATION_RQ_QUEUE_NAME", "notifications-test")
    event = {"event": "transaction.exception", "tenant_id": "tenant-a"}

    result = event_queue.enqueue_notification_event(event)

    assert result == {
        "status": "queued",
        "job_id": "notification-job-1",
        "queue": "notifications-test",
    }
    assert captured["queue_name"] == "notifications-test"
    assert captured["connection"] == ("redis", "redis://test/0")
    assert captured["function"] is event_queue._process_notification_event
    assert captured["event"] is event
    assert captured["kwargs"]["job_timeout"] == 30
    assert captured["kwargs"]["retry"].max == 3
    assert captured["kwargs"]["retry"].interval == [10, 30, 60]
    assert captured["kwargs"]["on_failure"] is failure_handler


def test_notification_event_queue_rejects_malformed_event():
    event_queue = importlib.import_module(
        "pesaguard.workers.notifications.event_queue"
    )

    assert event_queue.enqueue_notification_event({"tenant_id": "tenant-a"}) == {
        "status": "failed",
        "error": "invalid_notification_event",
    }


def test_email_catalog_events_require_explicit_email_delivery(monkeypatch):
    import importlib
    from types import SimpleNamespace

    from pesaguard_backend_pipeline.communications.events import build_notification_event
    from pesaguard_backend_pipeline.communications.events import publish_notification_event

    event = build_notification_event(
        "email.catalog",
        tenant_id="tenant-a",
        recipient="user-a",
        context={"template_key": "report_generation_completed"},
        event_id="report-ready-1",
        delivery_channel="email",
    )
    assert event["delivery_channel"] == "email"

    with pytest.raises(ValueError, match="require email delivery"):
        build_notification_event(
            "email.catalog",
            tenant_id="tenant-a",
            recipient="user-a",
            context={"template_key": "report_generation_completed"},
            event_id="report-ready-2",
        )

    published = {}

    class Producer:
        def send(self, topic, **kwargs):
            published.update(topic=topic, **kwargs)

    producer_module = importlib.import_module("pesaguard_backend_pipeline.producer")
    monkeypatch.setattr(
        producer_module,
        "_producer_manager",
        SimpleNamespace(get_producer=lambda: Producer()),
    )
    assert publish_notification_event(event) is True
    assert published["value"]["delivery_channel"] == "email"
    assert published["value"]["recipient"] == "user-a"
