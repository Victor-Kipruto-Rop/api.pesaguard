"""Kafka reconciliation status requires committed progress and broker lag evidence."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

import event_bus
import public_status
import public_status_reconciliation
from pesaguard.workers.reconciliation import status_evidence


def test_reconciliation_writer_records_only_aggregate_outcomes(monkeypatch):
    values = {}

    class Connection:
        def time(self):
            return 1000, 0

        def pipeline(self):
            return self

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def hset(self, key, field, value):
            values.setdefault(key, {})[field] = value

        def expire(self, *_args):
            return None

        def execute(self):
            return None

    monkeypatch.setattr(status_evidence, "create_redis_client", lambda *_a, **_kw: Connection())
    status_evidence.record_batch_outcome(0, 0)
    assert not values
    status_evidence.record_batch_outcome(2, 0)
    assert values[status_evidence.progress_key()]["last_success_at"] == 1000
    status_evidence.record_batch_outcome(1, 1)
    assert values[status_evidence.progress_key()]["last_failure_at"] == 1000


@pytest.mark.parametrize("lag,success,failure,expected", [
    (0, 990, 0, "operational"),
    (1, 990, 0, "unknown"),
    (101, 990, 0, "degraded"),
    (0, 0, 0, "unknown"),
    (0, 990, 995, "degraded"),
])
def test_reconciliation_requires_recent_commit_and_empty_broker_backlog(
    monkeypatch, lag, success, failure, expected
):
    monkeypatch.setenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
    monkeypatch.setattr(event_bus, "query_broker_lag", lambda *_a, **_kw: {
        "pesaguard-reconciliation-v2": {"pesaguard.transactions.raw:0": lag}
    })

    class Connection:
        def hgetall(self, _key):
            return {b"last_success_at": str(success).encode(), b"last_failure_at": str(failure).encode()}

        def time(self):
            return 1000, 0

    monkeypatch.setattr(public_status_reconciliation, "create_redis_client", lambda *_a, **_kw: Connection())
    assert public_status_reconciliation._collect()["status"] == expected


def test_reconciliation_measurement_requires_worker_heartbeat(monkeypatch):
    now = datetime.now(timezone.utc).isoformat()
    monkeypatch.setattr(public_status_reconciliation, "_cache", {"checked_at": 0.0, "result": None})
    monkeypatch.setattr(public_status_reconciliation, "_collect", lambda: {
        "status": "operational", "observedAt": now,
    })
    health = {"checks": {"redis": {"status": "ok"}, "kafka": {"status": "ok"}}}
    service = {"id": "reconciliation", "status": "unknown"}
    public_status_reconciliation.attach_reconciliation_evidence({"services": [service]}, health)
    assert service["status"] == "unknown"

    monkeypatch.setattr(public_status_reconciliation, "_cache", {"checked_at": 0.0, "result": None})
    service = {"id": "reconciliation", "status": "operational", "lastSeenAt": now}
    payload = {"services": [service]}
    public_status_reconciliation.attach_reconciliation_evidence(payload, health)
    measurement = next(item for item in public_status._monitor_measurements(payload) if item["id"] == "reconciliation")
    assert measurement["status"] == "operational"
    assert measurement["source"] == "reconciliation-progress"
