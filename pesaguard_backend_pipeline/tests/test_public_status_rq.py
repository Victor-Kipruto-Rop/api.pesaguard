"""RQ evidence must describe queue state without inspecting job payloads."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

import public_status
import public_status_rq


@pytest.mark.parametrize("pending,failed,worker_state,started,progress,expected", [
    ({}, {}, "idle", 0, {}, ("operational", "operational")),
    ({"transaction_events": 1}, {}, "idle", 0, {}, ("unknown", "unknown")),
    ({"transaction_events": 101}, {}, "idle", 0, {}, ("degraded", "degraded")),
    ({}, {"notification_events": 1}, "idle", 0, {}, ("operational", "degraded")),
    ({}, {}, "busy", 1, {}, ("unknown", "unknown")),
    ({}, {}, "busy", 1, {"transaction_events": {"last_success_at": 990}}, ("operational", "unknown")),
    ({}, {}, "idle", 0, {"notification_events": {"last_failure_at": 990}}, ("operational", "degraded")),
])
def test_rq_queue_evidence_requires_idle_workers_and_clean_queues(
    monkeypatch, pending, failed, worker_state, started, progress, expected
):
    import rq
    import rq.registry
    from pesaguard.infrastructure.cache import redis as redis_module

    monkeypatch.setenv("RQ_QUEUE_NAME", "transaction_events")
    monkeypatch.setenv("IMPORT_QUEUE_NAME", "batch_imports")
    monkeypatch.setenv("NOTIFICATION_RQ_QUEUE_NAME", "notification_events")
    class Connection:
        def time(self):
            return 1000, 0

        def hgetall(self, key):
            values = progress.get(key.rsplit(":", 1)[-1], {})
            return {name.encode(): str(value).encode() for name, value in values.items()}

    monkeypatch.setattr(redis_module, "create_redis_client", lambda *_args, **_kwargs: Connection())

    class Queue:
        def __init__(self, *, name, connection):
            self.name = name

        @property
        def count(self):
            return pending.get(self.name, 0)

    class Worker:
        @classmethod
        def all(cls, *, connection):
            return [cls()]

        def queue_names(self):
            return [
                "critical_alerts", "transaction_events", "webhooks",
                "notification_events", "batch_imports", "default",
            ]

        def get_state(self):
            return worker_state

    class FailedRegistry:
        def __init__(self, *, queue):
            self.queue = queue

        @property
        def count(self):
            return failed.get(self.queue.name, 0)

    class StartedRegistry:
        def __init__(self, *, queue):
            self.queue = queue

        @property
        def count(self):
            return started

    monkeypatch.setattr(rq, "Queue", Queue)
    monkeypatch.setattr(rq, "Worker", Worker)
    monkeypatch.setattr(rq.registry, "FailedJobRegistry", FailedRegistry)
    monkeypatch.setattr(rq.registry, "StartedJobRegistry", StartedRegistry)
    result = public_status_rq._collect()
    assert (result["transaction-processing"]["status"], result["background-processing"]["status"]) == expected
    if progress.get("transaction_events", {}).get("last_success_at"):
        assert result["transaction-processing"]["observedAt"] == "1970-01-01T00:16:30Z"


def test_rq_queue_without_registered_worker_is_outage(monkeypatch):
    import rq
    import rq.registry
    from pesaguard.infrastructure.cache import redis as redis_module

    class Connection:
        def time(self):
            return 1000, 0

        def hgetall(self, key):
            return {}

    monkeypatch.setattr(redis_module, "create_redis_client", lambda *_args, **_kwargs: Connection())
    monkeypatch.setattr(rq.Worker, "all", lambda **_kwargs: [])

    class Queue:
        def __init__(self, *, name, connection):
            self.name = name

        count = 0

    class Registry:
        def __init__(self, *, queue):
            pass

        count = 0

    monkeypatch.setattr(rq, "Queue", Queue)
    monkeypatch.setattr(rq.registry, "FailedJobRegistry", Registry)
    monkeypatch.setattr(rq.registry, "StartedJobRegistry", Registry)
    result = public_status_rq._collect()
    assert {key: value["status"] for key, value in result.items()} == {
        "transaction-ingestion": "outage", "transaction-processing": "outage", "background-processing": "outage",
    }


def test_rq_evidence_is_timestamped_and_accepted_by_measurement_contract(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "test")
    monkeypatch.setattr(public_status_rq, "_cache", {"checked_at": 0.0, "observed_at": None, "result": None})
    monkeypatch.setattr(public_status_rq, "_collect", lambda: {
        "transaction-processing": "operational", "background-processing": "degraded",
    })
    heartbeat_seen = datetime.now(timezone.utc) - timedelta(seconds=30)
    payload = {"services": [
        {"id": "transaction-processing", "status": "operational", "lastSeenAt": heartbeat_seen.isoformat()},
        {"id": "background-processing", "status": "operational"},
    ]}
    health = {"checks": {"redis": {"status": "ok"}}}
    public_status_rq.attach_rq_evidence(payload, health)
    measurements = {item["id"]: item for item in public_status._monitor_measurements(payload)}
    assert measurements["transaction-processing"]["source"] == "rq-queue"
    assert measurements["transaction-processing"]["status"] == "operational"
    assert measurements["background-processing"]["status"] == "degraded"
    assert measurements["transaction-processing"]["observedAt"] == payload["services"][0]["observedAt"]
    assert datetime.fromisoformat(measurements["transaction-processing"]["validUntil"].replace("Z", "+00:00")) == heartbeat_seen + timedelta(seconds=120)


def test_idle_rq_registration_without_fresh_process_heartbeat_stays_unknown(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "test")
    monkeypatch.setattr(public_status_rq, "_cache", {"checked_at": 0.0, "observed_at": None, "result": None})
    monkeypatch.setattr(public_status_rq, "_collect", lambda: {
        "transaction-processing": "operational", "background-processing": "operational",
    })
    payload = {"services": [
        {"id": "transaction-processing", "status": "unknown"},
        {"id": "background-processing", "status": "unknown"},
    ]}
    public_status_rq.attach_rq_evidence(payload, {"checks": {"redis": {"status": "ok"}}})
    measurements = {item["id"]: item for item in public_status._monitor_measurements(payload)}
    assert measurements["transaction-processing"]["status"] == "unknown"
    assert measurements["background-processing"]["verified"] is False


def test_active_rq_progress_expires_from_completion_time(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "test")
    monkeypatch.setattr(public_status_rq, "_cache", {"checked_at": 0.0, "observed_at": None, "result": None})
    completed_at = datetime.now(timezone.utc) - timedelta(seconds=119)
    monkeypatch.setattr(public_status_rq, "_collect", lambda: {
        "transaction-processing": {
            "status": "operational", "observedAt": completed_at.isoformat(),
        },
    })
    payload = {"services": [{
        "id": "transaction-processing", "status": "operational",
        "lastSeenAt": datetime.now(timezone.utc).isoformat(),
    }]}
    public_status_rq.attach_rq_evidence(payload, {"checks": {"redis": {"status": "ok"}}})
    measurement = next(item for item in public_status._monitor_measurements(payload) if item["id"] == "transaction-processing")
    assert measurement["status"] == "operational"
    assert datetime.fromisoformat(measurement["validUntil"].replace("Z", "+00:00")) == completed_at + timedelta(seconds=120)
