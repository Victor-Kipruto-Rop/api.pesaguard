"""RQ completion evidence records only queue outcomes, never job data."""

from pesaguard.workers.status_reporting_rq import StatusReportingWorker, progress_key


def test_rq_progress_record_is_environment_scoped_and_short_lived(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "staging")
    calls = []

    class Pipeline:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        def hset(self, *args):
            calls.append(("hset", *args))

        def expire(self, *args):
            calls.append(("expire", *args))

        def execute(self):
            calls.append(("execute",))

    class Connection:
        def time(self):
            return 1000, 42

        def pipeline(self):
            return Pipeline()

    worker = object.__new__(StatusReportingWorker)
    worker.connection = Connection()
    worker._record_outcome("transaction_events", "success")
    key = progress_key("transaction_events")
    assert key == "pesaguard:status:rq-progress:staging:transaction_events"
    assert calls == [
        ("hset", key, "last_success_at", 1000),
        ("expire", key, 600),
        ("execute",),
    ]
