from __future__ import annotations

import pytest

import worker_health


def test_refresh_worker_heartbeat_writes_expiring_liveness_key(monkeypatch):
    writes = []

    class Client:
        def set(self, key, value, *, ex):
            writes.append((key, value, ex))

    class RedisService:
        def client(self):
            return Client()

    monkeypatch.setattr(worker_health, "_redis_service", RedisService())

    worker_health.refresh_worker_heartbeat("scheduler")

    assert writes == [
        (
            "pesaguard:health:worker:scheduler",
            "running",
            worker_health.WORKER_HEARTBEAT_TTL_SECONDS,
        )
    ]


def test_worker_heartbeat_key_rejects_unknown_names():
    with pytest.raises(ValueError, match="unsupported worker health name"):
        worker_health.worker_heartbeat_key("arbitrary")
