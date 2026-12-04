import importlib
import sys
import types


def test_transaction_outbox_queue_preserves_rq_contract(monkeypatch):
    queue_module = importlib.import_module(
        "pesaguard.workers.transactions.outbox_queue"
    )
    tasks = importlib.import_module("pesaguard.workers.rq_tasks")
    captured = {}

    class FakeQueue:
        def __init__(self, *, name, connection):
            self.name = name
            captured["queue_name"] = name
            captured["connection"] = connection

        def fetch_job(self, job_id):
            captured["fetched_job_id"] = job_id
            return types.SimpleNamespace(
                get_status=lambda refresh: "finished",
                delete=lambda **kwargs: captured.update(deleted_job=kwargs),
            )

        def enqueue(self, function, **kwargs):
            captured["function"] = function
            captured["kwargs"] = kwargs

    rq_module = types.ModuleType("rq")
    rq_module.Queue = FakeQueue
    monkeypatch.setitem(sys.modules, "redis", types.ModuleType("redis"))
    monkeypatch.setitem(sys.modules, "rq", rq_module)
    monkeypatch.setattr(
        queue_module,
        "create_redis_client",
        lambda url, **kwargs: ("redis", url, kwargs),
    )
    monkeypatch.setattr(tasks, "REDIS_URL", "redis://test/0")
    monkeypatch.setattr(tasks, "RQ_QUEUE_NAME", "transaction-test")
    drain = lambda: None
    monkeypatch.setattr(tasks, "drain_transaction_outbox", drain)

    result = queue_module.enqueue_transaction_outbox_drain()

    assert result == {
        "status": "queued",
        "job_id": "transaction-outbox-drain",
        "queue": "transaction-test",
    }
    assert captured["queue_name"] == "transaction-test"
    assert captured["fetched_job_id"] == "transaction-outbox-drain"
    assert captured["deleted_job"] == {"remove_from_queue": True}
    assert captured["connection"] == (
        "redis",
        "redis://test/0",
        {"socket_connect_timeout": 5, "socket_timeout": 5},
    )
    assert captured["function"] is drain
    assert captured["kwargs"] == {
        "job_id": "transaction-outbox-drain",
        "job_timeout": 60,
        "result_ttl": 0,
        "failure_ttl": 60,
    }


def test_transaction_outbox_queue_reuses_an_active_drain_job(monkeypatch):
    queue_module = importlib.import_module(
        "pesaguard.workers.transactions.outbox_queue"
    )
    tasks = importlib.import_module("pesaguard.workers.rq_tasks")
    captured = {"enqueue_calls": 0}

    class FakeQueue:
        def __init__(self, *, name, connection):
            pass

        def fetch_job(self, job_id):
            captured["job_id"] = job_id
            return types.SimpleNamespace(
                get_status=lambda refresh: types.SimpleNamespace(value="started"),
                delete=lambda **kwargs: captured.update(deleted_job=kwargs),
            )

        def enqueue(self, function, **kwargs):
            captured["enqueue_calls"] += 1

    rq_module = types.ModuleType("rq")
    rq_module.Queue = FakeQueue
    monkeypatch.setitem(sys.modules, "redis", types.ModuleType("redis"))
    monkeypatch.setitem(sys.modules, "rq", rq_module)
    monkeypatch.setattr(
        queue_module,
        "create_redis_client",
        lambda url, **kwargs: ("redis", url, kwargs),
    )
    monkeypatch.setattr(tasks, "REDIS_URL", "redis://test/0")
    monkeypatch.setattr(tasks, "RQ_QUEUE_NAME", "transaction-test")

    result = queue_module.enqueue_transaction_outbox_drain()

    assert result == {
        "status": "queued",
        "job_id": "transaction-outbox-drain",
        "queue": "transaction-test",
    }
    assert captured == {
        "enqueue_calls": 0,
        "job_id": "transaction-outbox-drain",
    }


def test_transaction_outbox_queue_does_not_expose_queue_errors(monkeypatch):
    queue_module = importlib.import_module(
        "pesaguard.workers.transactions.outbox_queue"
    )
    tasks = importlib.import_module("pesaguard.workers.rq_tasks")

    class FailedQueue:
        def __init__(self, *, name, connection):
            pass

        def fetch_job(self, job_id):
            raise RuntimeError("redis://user:secret@example.test/0")

    rq_module = types.ModuleType("rq")
    rq_module.Queue = FailedQueue
    monkeypatch.setitem(sys.modules, "redis", types.ModuleType("redis"))
    monkeypatch.setitem(sys.modules, "rq", rq_module)
    monkeypatch.setattr(
        queue_module,
        "create_redis_client",
        lambda url, **kwargs: ("redis", url, kwargs),
    )
    monkeypatch.setattr(tasks, "REDIS_URL", "redis://test/0")
    monkeypatch.setattr(tasks, "RQ_QUEUE_NAME", "transaction-test")

    result = queue_module.enqueue_transaction_outbox_drain()

    assert result == {"status": "deferred", "error": "queue_unavailable"}
