import hashlib
import importlib
import sys
import types


def test_onboarding_queue_uses_stable_identity_and_failure_callback(monkeypatch):
    queue_module = importlib.import_module("pesaguard.workers.onboarding.queue")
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

        def enqueue(self, function, tenant_id, organization_id, submission_id, **kwargs):
            captured["enqueued"] = (
                function,
                tenant_id,
                organization_id,
                submission_id,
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
        raising=False,
    )
    monkeypatch.setattr(tasks, "REDIS_URL", "redis://test/0")
    monkeypatch.setattr(tasks, "RQ_QUEUE_NAME", "onboarding-test")
    failure_handler = lambda *_args: None
    monkeypatch.setattr(tasks, "handle_job_failure", failure_handler)
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "test")

    result = queue_module.enqueue_onboarding_submission(
        "tenant-a",
        "organization-a",
        "submission-a",
    )
    expected_id = "onboarding-submission-" + hashlib.sha256(
        b"tenant-a\0organization-a\0submission-a"
    ).hexdigest()[:32]

    assert result == {
        "status": "queued",
        "job_id": expected_id,
        "queue": "onboarding-test",
    }
    assert captured["queue_name"] == "onboarding-test"
    assert captured["fetched_job_id"] == expected_id
    assert captured["connection"] == (
        "redis",
        "redis://test/0",
        {"socket_connect_timeout": 5, "socket_timeout": 5},
    )
    function, tenant_id, organization_id, submission_id, kwargs = captured["enqueued"]
    assert function == "api_core_jobs.process_onboarding_submission"
    assert (tenant_id, organization_id, submission_id) == (
        "tenant-a",
        "organization-a",
        "submission-a",
    )
    assert kwargs["job_id"] == expected_id
    assert kwargs["job_timeout"] == 60
    assert kwargs["retry"].max == 3
    assert kwargs["retry"].interval == [10, 30, 60]
    assert kwargs["on_failure"] == (
        "callback",
        queue_module.handle_onboarding_submission_failure,
    )


def test_onboarding_queue_reuses_active_job_without_duplicate(monkeypatch):
    queue_module = importlib.import_module("pesaguard.workers.onboarding.queue")
    tasks = importlib.import_module("pesaguard.workers.rq_tasks")
    captured = {}

    class ExistingJob:
        def get_status(self, *, refresh):
            assert refresh is True
            return "started"

        def delete(self):
            raise AssertionError("an active onboarding job must not be deleted")

    class FakeQueue:
        name = "onboarding-test"

        def __init__(self, *, name, connection):
            pass

        def fetch_job(self, job_id):
            captured["job_id"] = job_id
            return ExistingJob()

        def enqueue(self, *args, **kwargs):
            raise AssertionError("an active onboarding job must not be enqueued again")

    rq_module = types.ModuleType("rq")
    rq_module.Queue = FakeQueue
    rq_module.Retry = lambda **kwargs: None
    monkeypatch.setitem(sys.modules, "redis", types.ModuleType("redis"))
    monkeypatch.setitem(sys.modules, "rq", rq_module)
    monkeypatch.setattr(
        queue_module,
        "create_redis_client",
        lambda *_args, **_kwargs: None,
        raising=False,
    )
    monkeypatch.setattr(tasks, "REDIS_URL", "redis://test/0")
    monkeypatch.setattr(tasks, "RQ_QUEUE_NAME", "onboarding-test")

    result = queue_module.enqueue_onboarding_submission(
        "tenant-a",
        "organization-a",
        "submission-a",
    )

    assert result["status"] == "queued"
    assert result["job_id"] == captured["job_id"]
