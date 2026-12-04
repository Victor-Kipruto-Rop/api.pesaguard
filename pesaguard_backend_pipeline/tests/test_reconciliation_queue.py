import hashlib
import importlib
import sys
import types


def test_reconciliation_queue_uses_stable_identity_and_retry_contract(monkeypatch):
    queue_module = importlib.import_module("pesaguard.workers.reconciliation.queue")
    tasks = importlib.import_module("pesaguard.workers.rq_tasks")
    captured = {}

    class FakeRetry:
        def __init__(self, *, max, interval):
            self.max = max
            self.interval = interval

    class FakeQueue:
        def __init__(self, *, name, connection):
            self.name = name
            captured["queue_name"] = name
            captured["connection"] = connection

        def fetch_job(self, job_id):
            captured["fetched_job_id"] = job_id
            return None

        def enqueue(self, function, tenant_id, transaction_id, **kwargs):
            captured["enqueued"] = (function, tenant_id, transaction_id, kwargs)

    rq_module = types.ModuleType("rq")
    rq_module.Queue = FakeQueue
    rq_module.Retry = FakeRetry
    monkeypatch.setitem(sys.modules, "redis", types.ModuleType("redis"))
    monkeypatch.setitem(sys.modules, "rq", rq_module)
    monkeypatch.setattr(
        queue_module,
        "create_redis_client",
        lambda url, **kwargs: ("redis", url, kwargs),
    )
    monkeypatch.setattr(tasks, "REDIS_URL", "redis://test/0")
    monkeypatch.setattr(tasks, "RQ_QUEUE_NAME", "reconciliation-test")
    failure_handler = lambda *_args: None
    monkeypatch.setattr(tasks, "handle_job_failure", failure_handler)

    result = queue_module.enqueue_reconciliation_request(
        "tenant-a",
        "transaction-1",
        "request-key",
    )
    expected_id = "reconciliation-" + hashlib.sha256(
        b"tenant-a\0transaction-1\0request-key"
    ).hexdigest()

    assert result == {
        "status": "queued",
        "job_id": expected_id,
        "queue": "reconciliation-test",
    }
    assert captured["queue_name"] == "reconciliation-test"
    assert captured["fetched_job_id"] == expected_id
    assert captured["connection"] == (
        "redis",
        "redis://test/0",
        {"socket_connect_timeout": 5, "socket_timeout": 5},
    )
    function, tenant_id, transaction_id, kwargs = captured["enqueued"]
    assert function == "api_core_jobs.process_reconciliation_request"
    assert (tenant_id, transaction_id) == ("tenant-a", "transaction-1")
    assert kwargs["job_id"] == expected_id
    assert kwargs["job_timeout"] == 300
    assert kwargs["retry"].max == 3
    assert kwargs["retry"].interval == [10, 30, 60]
    assert kwargs["on_failure"] is failure_handler


def test_reconciliation_queue_does_not_enqueue_existing_job(monkeypatch):
    queue_module = importlib.import_module("pesaguard.workers.reconciliation.queue")
    tasks = importlib.import_module("pesaguard.workers.rq_tasks")
    expected_id = "reconciliation-" + hashlib.sha256(
        b"tenant-a\0tx-1\0key"
    ).hexdigest()
    captured = {}

    class FakeQueue:
        name = "reconciliation-test"

        def __init__(self, *, name, connection):
            pass

        def fetch_job(self, job_id):
            captured["fetched_job_id"] = job_id
            return object()

        def enqueue(self, *args, **kwargs):
            raise AssertionError("an existing reconciliation job must not be queued again")

    class FakeRetry:
        def __init__(self, **kwargs):
            pass

    rq_module = types.ModuleType("rq")
    rq_module.Queue = FakeQueue
    rq_module.Retry = FakeRetry
    monkeypatch.setitem(sys.modules, "redis", types.ModuleType("redis"))
    monkeypatch.setitem(sys.modules, "rq", rq_module)
    monkeypatch.setattr(queue_module, "create_redis_client", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(tasks, "REDIS_URL", "redis://test/0")
    monkeypatch.setattr(tasks, "RQ_QUEUE_NAME", "reconciliation-test")
    monkeypatch.setattr(tasks, "handle_job_failure", lambda *_args: None)
    result = queue_module.enqueue_reconciliation_request("tenant-a", "tx-1", "key")

    assert result == {
        "status": "queued",
        "job_id": expected_id,
        "queue": "reconciliation-test",
    }
    assert captured["fetched_job_id"] == expected_id
