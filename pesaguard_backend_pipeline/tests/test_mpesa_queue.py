import importlib
import sys
import types


def test_mpesa_verification_queue_preserves_idempotency_and_retry_contract(monkeypatch):
    queue_module = importlib.import_module("pesaguard.workers.mpesa.queue")
    tasks = importlib.import_module("pesaguard.workers.rq_tasks")
    captured = {}

    class FakeRetry:
        def __init__(self, *, max, interval):
            self.max = max
            self.interval = interval

    class FakeQueue:
        def __init__(self, *, name, connection):
            captured["queue_name"] = name
            captured["connection"] = connection

        def fetch_job(self, job_id):
            captured["fetched_job_id"] = job_id
            return None

        def enqueue(self, function, tenant_id, integration_id, verification_id, **kwargs):
            captured["enqueued"] = (
                function,
                tenant_id,
                integration_id,
                verification_id,
                kwargs,
            )

    rq_module = types.ModuleType("rq")
    rq_module.Queue = FakeQueue
    rq_module.Retry = FakeRetry
    rq_module.Callback = lambda callback: ("callback", callback)
    monkeypatch.setitem(sys.modules, "redis", types.ModuleType("redis"))
    monkeypatch.setitem(sys.modules, "rq", rq_module)
    monkeypatch.setattr(
        queue_module,
        "create_redis_client",
        lambda url, **kwargs: ("redis", url, kwargs),
    )
    monkeypatch.setattr(tasks, "REDIS_URL", "redis://test/0")
    monkeypatch.setattr(tasks, "RQ_QUEUE_NAME", "mpesa-test")
    failure_handler = lambda *_args: None
    monkeypatch.setattr(tasks, "handle_job_failure", failure_handler)

    result = queue_module.enqueue_mpesa_verification(
        "tenant-a",
        "integration-1",
        "verification-1",
    )

    assert result == {
        "status": "queued",
        "job_id": "mpesa-verification-verification-1",
        "queue": "mpesa-test",
    }
    assert captured["queue_name"] == "mpesa-test"
    assert captured["fetched_job_id"] == "mpesa-verification-verification-1"
    assert captured["connection"] == (
        "redis",
        "redis://test/0",
        {"socket_connect_timeout": 5, "socket_timeout": 5},
    )
    function, tenant_id, integration_id, verification_id, kwargs = captured["enqueued"]
    assert function == "api_core_jobs.verify_mpesa_integration"
    assert (tenant_id, integration_id, verification_id) == (
        "tenant-a",
        "integration-1",
        "verification-1",
    )
    assert kwargs["job_timeout"] == 90
    assert kwargs["retry"].max == 3
    assert kwargs["retry"].interval == [10, 30, 60]
    assert kwargs["on_failure"] == ("callback", failure_handler)


def test_mpesa_callback_queue_enqueues_only_a_bounded_drain_job(monkeypatch):
    queue_module = importlib.import_module(
        "pesaguard.workers.mpesa.callback_queue"
    )
    tasks = importlib.import_module("pesaguard.workers.rq_tasks")
    captured = {}

    class FakeQueue:
        def __init__(self, *, name, connection):
            captured["queue_name"] = name
            captured["connection"] = connection

        def fetch_job(self, job_id):
            captured["fetched_job_id"] = job_id
            return None

        def enqueue(self, function, *args, **kwargs):
            captured["enqueued"] = (function, args, kwargs)

    monkeypatch.setitem(sys.modules, "rq", types.SimpleNamespace(Queue=FakeQueue))
    monkeypatch.setattr(
        queue_module,
        "create_redis_client",
        lambda url, **kwargs: ("redis", url, kwargs),
    )
    monkeypatch.setattr(tasks, "REDIS_URL", "redis://test/0")
    monkeypatch.setattr(tasks, "RQ_QUEUE_NAME", "callbacks-test")

    result = queue_module.enqueue_mpesa_callback_drain(limit=500)

    assert result == {
        "status": "queued",
        "job_id": "mpesa-callback-inbox-drain",
        "queue": "callbacks-test",
    }
    function, args, kwargs = captured["enqueued"]
    assert function == "api_core_jobs.drain_mpesa_callback_inbox"
    assert args == (100,)
    assert kwargs == {
        "job_id": "mpesa-callback-inbox-drain",
        "job_timeout": 240,
        "result_ttl": 0,
        "failure_ttl": 60,
    }


def test_mpesa_callback_queue_reuses_an_active_drain_job(monkeypatch):
    queue_module = importlib.import_module(
        "pesaguard.workers.mpesa.callback_queue"
    )
    tasks = importlib.import_module("pesaguard.workers.rq_tasks")
    captured = {}

    class ExistingJob:
        def get_status(self, *, refresh):
            assert refresh is True
            return "started"

        def delete(self, **_kwargs):
            raise AssertionError("an active callback drain must not be deleted")

    class FakeQueue:
        def __init__(self, *, name, connection):
            pass

        def fetch_job(self, job_id):
            captured["fetched_job_id"] = job_id
            return ExistingJob()

        def enqueue(self, *_args, **_kwargs):
            raise AssertionError("an active drain job should be reused")

    monkeypatch.setitem(sys.modules, "rq", types.SimpleNamespace(Queue=FakeQueue))
    monkeypatch.setattr(
        queue_module,
        "create_redis_client",
        lambda url, **kwargs: ("redis", url, kwargs),
    )
    monkeypatch.setattr(tasks, "REDIS_URL", "redis://test/0")
    monkeypatch.setattr(tasks, "RQ_QUEUE_NAME", "callbacks-test")

    result = queue_module.enqueue_mpesa_callback_drain()

    assert result == {
        "status": "queued",
        "job_id": "mpesa-callback-inbox-drain",
        "queue": "callbacks-test",
    }
