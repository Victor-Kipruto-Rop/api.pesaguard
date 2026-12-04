import importlib
import sys
import types


def test_transaction_event_queue_preserves_retry_and_legacy_job_contract(monkeypatch):
    queue_module = importlib.import_module(
        "pesaguard.workers.transactions.event_queue"
    )
    tasks = importlib.import_module("pesaguard.workers.rq_tasks")
    legacy = importlib.import_module("background_tasks")
    captured = {}

    class FakeRetry:
        def __init__(self, *, max, interval):
            self.max = max
            self.interval = interval

    class FakeQueue:
        def __init__(self, *, name, connection):
            captured["queue_name"] = name
            captured["connection"] = connection

        def enqueue(self, function, topic, payload, **kwargs):
            captured["enqueued"] = (function, topic, payload, kwargs)
            return types.SimpleNamespace(id="transaction-event-job")

    rq_module = types.ModuleType("rq")
    rq_module.Queue = FakeQueue
    rq_module.Retry = FakeRetry
    failure_handler = lambda *_args: None
    rq_module.Callback = lambda callback: ("callback", callback)
    monkeypatch.setitem(sys.modules, "redis", types.ModuleType("redis"))
    monkeypatch.setitem(sys.modules, "rq", rq_module)
    monkeypatch.setattr(
        queue_module,
        "create_redis_client",
        lambda url, **kwargs: ("redis", url, kwargs),
    )
    monkeypatch.setattr(tasks, "REDIS_URL", "redis://test/0")
    monkeypatch.setattr(tasks, "RQ_QUEUE_NAME", "transaction-test")
    monkeypatch.setattr(tasks, "handle_job_failure", failure_handler)
    payload = {"TransID": "transaction-1"}

    result = legacy.enqueue_transaction_event("transactions.raw", payload)

    assert result == {
        "status": "queued",
        "job_id": "transaction-event-job",
        "queue": "transaction-test",
    }
    assert captured["queue_name"] == "transaction-test"
    assert captured["connection"] == (
        "redis",
        "redis://test/0",
        {"socket_connect_timeout": 5, "socket_timeout": 5},
    )
    function, topic, queued_payload, kwargs = captured["enqueued"]
    assert function is queue_module.publish_transaction_event_job
    assert function is legacy._publish_transaction_event
    assert (topic, queued_payload) == ("transactions.raw", payload)
    assert kwargs["job_timeout"] == 30
    assert kwargs["retry"].max == 3
    assert kwargs["retry"].interval == [10, 30, 60]
    assert kwargs["on_failure"] == ("callback", failure_handler)
