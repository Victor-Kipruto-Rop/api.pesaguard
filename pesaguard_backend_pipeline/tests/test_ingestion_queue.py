import importlib
import sys
import types


def test_batch_import_queue_preserves_queue_and_worker_contract(monkeypatch):
    queue_module = importlib.import_module("pesaguard.workers.ingestion.queue")
    tasks = importlib.import_module("pesaguard.workers.rq_tasks")
    batch_ingestion = importlib.import_module(
        "pesaguard.modules.transactions.application.batch_ingestion"
    )
    captured = {}

    class FakeQueue:
        def __init__(self, *, name, connection):
            captured["queue_name"] = name
            captured["connection"] = connection

        def fetch_job(self, job_id):
            captured["lookup_job_id"] = job_id
            return None

        def enqueue(self, function, **kwargs):
            captured["function"] = function
            captured["kwargs"] = kwargs
            return types.SimpleNamespace(id="batch-import-job")

    rq_module = types.ModuleType("rq")
    rq_module.Queue = FakeQueue
    monkeypatch.setitem(sys.modules, "redis", types.ModuleType("redis"))
    monkeypatch.setitem(sys.modules, "rq", rq_module)
    monkeypatch.setattr(queue_module, "create_redis_client", lambda url: ("redis", url))
    monkeypatch.setattr(tasks, "REDIS_URL", "redis://test/0")
    monkeypatch.setenv("IMPORT_QUEUE_NAME", "imports-test")

    result = queue_module.enqueue_batch_import_drain()

    assert result == {"status": "queued", "job_id": "batch-import-job"}
    assert captured["queue_name"] == "imports-test"
    assert captured["connection"] == ("redis", "redis://test/0")
    assert captured["function"] is batch_ingestion.process_queued_imports
    assert captured["lookup_job_id"] == "batch-import-drain"
    assert captured["kwargs"] == {
        "job_id": "batch-import-drain",
        "job_timeout": 300,
    }
