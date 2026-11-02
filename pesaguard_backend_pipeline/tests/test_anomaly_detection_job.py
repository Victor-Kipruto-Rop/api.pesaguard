from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import scheduled_tasks
from data_protection import unprotect_payload
from models import Base, Transaction, TransactionOutbox
from scheduler import ScheduledTaskContext, SchedulerError


def _transaction(tenant_id: str, index: int, amount: int) -> Transaction:
    occurred_at = datetime.now(timezone.utc) - timedelta(minutes=10 - index)
    return Transaction(
        id=f"{tenant_id}-row-{index}",
        trans_id=f"{tenant_id}-receipt-{index}",
        tenant_id=tenant_id,
        trans_amount=amount,
        msisdn="254700000000",
        business_short_code="123456",
        trans_time=occurred_at.strftime("%Y%m%d%H%M%S"),
        raw_payload={"TransID": f"{tenant_id}-receipt-{index}"},
        status="VALIDATED",
        created_at=occurred_at,
    )


def test_scheduled_anomaly_scan_enqueues_bounded_tenant_job(monkeypatch):
    calls = []
    monkeypatch.setattr(
        "anomaly_detection_job.enqueue_tenant_anomaly_detection",
        lambda tenant_id, run_id, payload: calls.append(
            (tenant_id, run_id, payload)
        )
        or {"status": "queued", "job_id": "job-1"},
    )
    context = ScheduledTaskContext(
        tenant_id="tenant-a",
        job_key="hourly-anomaly-scan",
        run_id="run-1",
        scheduled_for=datetime.now(timezone.utc),
        attempt_number=1,
        idempotency_key="run-1",
    )

    result = scheduled_tasks.run_statistical_anomaly_scan(
        {"batch_size": 500, "lookback_hours": 72},
        context,
    )

    assert result == {"status": "queued", "job_id": "job-1"}
    assert calls == [
        ("tenant-a", "run-1", {"batch_size": 500, "lookback_hours": 72})
    ]


def test_rq_worker_writes_tenant_scoped_advisory_events_idempotently(monkeypatch):
    import anomaly_detection_job

    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    try:
        with factory() as session:
            session.add_all(
                [
                    _transaction("tenant-a", index, amount)
                    for index, amount in enumerate([99, 100, 101, 100, 1000])
                ]
                + [
                    _transaction("tenant-b", index, amount)
                    for index, amount in enumerate([10, 11, 9, 10, 10])
                ]
            )
            session.commit()

        monkeypatch.setattr(
            "background_tasks.enqueue_transaction_outbox_drain",
            lambda: {"status": "queued", "job_id": "outbox-job"},
        )
        result = anomaly_detection_job.run_tenant_anomaly_detection(
            "tenant-a",
            {
                "batch_size": 100,
                "lookback_hours": 24,
                "n_estimators": 16,
                "max_samples": 5,
            },
            session_factory=factory,
        )

        assert result["tenant_id"] == "tenant-a"
        assert result["analyzed_transactions"] == 5
        assert result["outbox_rows_created"] > 0
        assert result["outbox_drain_status"] == "queued"
        with factory() as session:
            rows = session.query(TransactionOutbox).all()
            assert rows
            assert {row.tenant_id for row in rows} == {"tenant-a"}
            events = [unprotect_payload(row.payload) for row in rows]
            assert all(event["event_type"] == "fraud.anomaly_detected" for event in events)
            assert all(
                "amount" not in event["payload"]
                and "msisdn" not in event["payload"]
                for event in events
            )

        duplicate_result = anomaly_detection_job.run_tenant_anomaly_detection(
            "tenant-a",
            {
                "batch_size": 100,
                "lookback_hours": 24,
                "n_estimators": 16,
                "max_samples": 5,
            },
            session_factory=factory,
        )

        assert duplicate_result["outbox_rows_created"] == 0
    finally:
        engine.dispose()


def test_scheduled_anomaly_scan_rejects_failed_queue_submission(monkeypatch):
    monkeypatch.setattr(
        "anomaly_detection_job.enqueue_tenant_anomaly_detection",
        lambda *_args: {"status": "failed", "error": "queue unavailable"},
    )
    context = SimpleNamespace(tenant_id="tenant-a", run_id="run-1")

    with pytest.raises(SchedulerError, match="queue"):
        scheduled_tasks.run_statistical_anomaly_scan({}, context)


def test_rq_enqueue_uses_stable_job_identity_for_scheduler_retries(monkeypatch):
    import sys

    import anomaly_detection_job

    class FakeJob:
        def __init__(self, job_id, status):
            self.job_id = job_id
            self.status = status

        def get_status(self, refresh=False):
            return self.status

        def delete(self):
            FakeQueue.jobs.pop(self.job_id, None)

    class FakeQueue:
        jobs = {}
        enqueued = []

        def __init__(self, *, name, connection):
            self.name = name
            self.connection = connection

        def fetch_job(self, job_id):
            return self.jobs.get(job_id)

        def enqueue(self, *args, **kwargs):
            self.enqueued.append((args, kwargs))
            self.jobs[kwargs["job_id"]] = FakeJob(kwargs["job_id"], "queued")

    monkeypatch.setitem(
        sys.modules,
        "redis",
        SimpleNamespace(from_url=lambda *_args, **_kwargs: object()),
    )
    monkeypatch.setitem(
        sys.modules,
        "rq",
        SimpleNamespace(Queue=FakeQueue, Retry=lambda **kwargs: kwargs),
    )
    monkeypatch.setattr("background_tasks.REDIS_URL", "redis://localhost/0")
    monkeypatch.setattr("background_tasks.RQ_QUEUE_NAME", "default")

    first = anomaly_detection_job.enqueue_tenant_anomaly_detection(
        "tenant-a", "scheduled-run-1", {"batch_size": 100}
    )
    retried = anomaly_detection_job.enqueue_tenant_anomaly_detection(
        "tenant-a", "scheduled-run-1", {"batch_size": 100}
    )

    assert first == retried
    assert len(FakeQueue.enqueued) == 1
    assert FakeQueue.enqueued[0][1]["job_id"] == first["job_id"]

    FakeQueue.jobs[first["job_id"]].status = "failed"
    recovered = anomaly_detection_job.enqueue_tenant_anomaly_detection(
        "tenant-a", "scheduled-run-1", {"batch_size": 100}
    )

    assert recovered == first
    assert len(FakeQueue.enqueued) == 2


def test_completed_rq_scan_is_not_reported_as_queued(monkeypatch):
    import sys

    import anomaly_detection_job

    class FakeJob:
        def get_status(self, refresh=False):
            return "finished"

    class FakeQueue:
        def __init__(self, *, name, connection):
            pass

        def fetch_job(self, job_id):
            return FakeJob()

    monkeypatch.setitem(
        sys.modules,
        "redis",
        SimpleNamespace(from_url=lambda *_args, **_kwargs: object()),
    )
    monkeypatch.setitem(
        sys.modules,
        "rq",
        SimpleNamespace(Queue=FakeQueue),
    )
    monkeypatch.setattr("background_tasks.REDIS_URL", "redis://localhost/0")
    monkeypatch.setattr("background_tasks.RQ_QUEUE_NAME", "default")

    result = anomaly_detection_job.enqueue_tenant_anomaly_detection(
        "tenant-a", "scheduled-run-1"
    )

    assert result["status"] == "completed"


def test_scheduled_anomaly_scan_accepts_already_completed_job(monkeypatch):
    monkeypatch.setattr(
        "anomaly_detection_job.enqueue_tenant_anomaly_detection",
        lambda *_args: {"status": "completed", "job_id": "job-1"},
    )
    context = SimpleNamespace(tenant_id="tenant-a", run_id="run-1")

    result = scheduled_tasks.run_statistical_anomaly_scan({}, context)

    assert result == {"status": "completed", "job_id": "job-1"}


def test_rq_enqueue_surfaces_queue_unavailability(monkeypatch):
    import sys

    import anomaly_detection_job

    def unavailable(*_args, **_kwargs):
        raise OSError("Redis is unavailable")

    monkeypatch.setitem(
        sys.modules,
        "redis",
        SimpleNamespace(from_url=unavailable),
    )
    monkeypatch.setattr("background_tasks.REDIS_URL", "redis://localhost/0")

    with pytest.raises(RuntimeError, match="unable to enqueue"):
        anomaly_detection_job.enqueue_tenant_anomaly_detection(
            "tenant-a", "scheduled-run-1"
        )
