"""Import status reports terminal outcomes without exposing import identifiers."""

from __future__ import annotations

import rq
import rq.registry
from datetime import datetime, timezone

import public_status
import public_status_rq
from pesaguard.workers.ingestion import status_evidence


def test_data_quality_rejection_does_not_count_as_platform_failure():
    assert not status_evidence.is_technical_import_failure([{"code": "IMPORT_RECORD_INVALID"}])
    assert not status_evidence.is_technical_import_failure([{"code": "DATA_QUALITY_REJECTED"}])
    assert status_evidence.is_technical_import_failure([{"code": "IMPORT_TECHNICAL_FAILURE"}])
    assert status_evidence.is_technical_import_failure([{"code": "IMPORT_WORKER_LEASE_EXPIRED"}])


class FakeRedis:
    def __init__(self):
        self.values = {}

    def time(self):
        return 1000, 0

    def hgetall(self, key):
        return self.values.get(key, {})

    def pipeline(self):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def hset(self, key, field, value):
        self.values.setdefault(key, {})[field.encode()] = str(value).encode()

    def expire(self, *_args):
        return None

    def execute(self):
        return None


def test_completed_import_is_required_for_ingestion_operational(monkeypatch):
    connection = FakeRedis()
    monkeypatch.setattr(status_evidence, "create_redis_client", lambda *_a, **_kw: connection)
    from pesaguard.infrastructure.cache import redis as redis_module
    monkeypatch.setattr(redis_module, "create_redis_client", lambda *_a, **_kw: connection)

    class Queue:
        def __init__(self, *, name, connection):
            self.name = name

        count = 0

    class Worker:
        @classmethod
        def all(cls, **_kwargs):
            return [cls()]

        def queue_names(self):
            return ["critical_alerts", "transaction_events", "webhooks", "notification_events", "batch_imports", "default"]

        def get_state(self):
            return "idle"

    class Registry:
        def __init__(self, *, queue):
            pass

        count = 0

    monkeypatch.setattr(rq, "Queue", Queue)
    monkeypatch.setattr(rq, "Worker", Worker)
    monkeypatch.setattr(rq.registry, "FailedJobRegistry", Registry)
    monkeypatch.setattr(rq.registry, "StartedJobRegistry", Registry)
    assert public_status_rq._collect()["transaction-ingestion"]["status"] == "unknown"
    status_evidence.record_import_outcomes([])
    assert public_status_rq._collect()["transaction-ingestion"]["status"] == "unknown"
    status_evidence.record_import_outcomes([{"import_id": "secret", "status": "completed"}])
    assert public_status_rq._collect()["transaction-ingestion"]["status"] == "operational"
    assert b"secret" not in repr(connection.values).encode()
    status_evidence.record_import_outcomes([{"import_id": "secret", "status": "failed"}])
    assert public_status_rq._collect()["transaction-ingestion"]["status"] == "operational"
    status_evidence.record_import_outcomes([{"import_id": "secret", "status": "failed", "technical_failure": True}])
    assert public_status_rq._collect()["transaction-ingestion"]["status"] == "degraded"


def test_import_outcome_requires_authenticated_worker_heartbeat(monkeypatch):
    monkeypatch.setattr(public_status_rq, "_cache", {"checked_at": 0.0, "observed_at": None, "result": None})
    completed_at = datetime.now(timezone.utc)
    monkeypatch.setattr(public_status_rq, "_collect", lambda: {
        "transaction-ingestion": {"status": "operational", "observedAt": completed_at.isoformat()}
    })
    service = {"id": "transaction-ingestion", "status": "unknown"}
    payload = {"services": [service]}
    public_status_rq.attach_rq_evidence(payload, {"checks": {"redis": {"status": "ok"}}})
    measurement = next(item for item in public_status._monitor_measurements(payload) if item["id"] == "transaction-ingestion")
    assert measurement["status"] == "unknown"
    assert measurement["source"] == "import-outcome"

    monkeypatch.setattr(public_status_rq, "_cache", {"checked_at": 0.0, "observed_at": None, "result": None})
    service = {"id": "transaction-ingestion", "status": "operational", "lastSeenAt": completed_at.isoformat()}
    payload = {"services": [service]}
    public_status_rq.attach_rq_evidence(payload, {"checks": {"redis": {"status": "ok"}}})
    measurement = next(item for item in public_status._monitor_measurements(payload) if item["id"] == "transaction-ingestion")
    assert measurement["status"] == "operational"
