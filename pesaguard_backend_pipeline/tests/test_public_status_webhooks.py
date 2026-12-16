"""Provider webhook evidence requires both real processing paths and queue readiness."""

from __future__ import annotations

from datetime import datetime, timezone

import public_status
import public_status_webhooks
from pesaguard.workers import status_webhook_evidence


class FakeRedis:
    def __init__(self, seconds):
        self.seconds = seconds
        self.values = {}

    def time(self):
        return self.seconds, 0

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


def test_webhook_evidence_requires_both_providers_and_clean_queue(monkeypatch):
    seconds = int(datetime.now(timezone.utc).timestamp())
    connection = FakeRedis(seconds)
    monkeypatch.setenv("REDIS_URL", "redis://isolated.invalid/0")
    monkeypatch.setattr(status_webhook_evidence, "create_redis_client", lambda *_a, **_kw: connection)
    monkeypatch.setattr(public_status_webhooks, "create_redis_client", lambda *_a, **_kw: connection)
    health = {"checks": {"redis": {"status": "ok"}}}

    def payload(queue="operational"):
        return {"services": [
            {"id": "webhooks", "status": "operational", "lastSeenAt": datetime.now(timezone.utc).isoformat()},
            {"id": "transaction-processing", "status": queue},
        ]}

    status_webhook_evidence.record_webhook_outcome("mpesa", "success")
    missing = payload()
    public_status_webhooks.attach_webhook_evidence(missing, health)
    assert "evidenceSource" not in missing["services"][0]

    status_webhook_evidence.record_webhook_outcome("resend", "success")
    ready = payload()
    public_status_webhooks.attach_webhook_evidence(ready, health)
    measurement = next(item for item in public_status._monitor_measurements(ready) if item["id"] == "webhooks")
    assert measurement["status"] == "operational"
    assert measurement["source"] == "webhook-progress"

    pending = payload(queue="unknown")
    public_status_webhooks.attach_webhook_evidence(pending, health)
    assert "evidenceSource" not in pending["services"][0]

    status_webhook_evidence.record_webhook_outcome("mpesa", "unknown", saturated=True)
    saturated = payload()
    public_status_webhooks.attach_webhook_evidence(saturated, health)
    assert "evidenceSource" not in saturated["services"][0]

    status_webhook_evidence.record_webhook_outcome("resend", "failure")
    degraded = payload()
    public_status_webhooks.attach_webhook_evidence(degraded, health)
    assert degraded["services"][0]["status"] == "degraded"
    assert degraded["services"][0]["evidenceSource"] == "webhook-progress"
