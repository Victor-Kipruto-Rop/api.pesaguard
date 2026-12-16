"""Scheduler status requires a completed cycle and a live worker heartbeat."""

from __future__ import annotations

from datetime import datetime, timezone

import public_status
import public_status_workflow
from pesaguard.workers.scheduled import status_evidence


def test_scheduler_cycle_classification():
    assert status_evidence.cycle_state({"scanned": 0, "dispatched": 0, "failed": 0},
                                       {"claimed": 0, "completed": 0, "continued": 0, "failed": 0},
                                       {"failed": 0}) == "operational"
    assert status_evidence.cycle_state({"scanned": 0, "dispatched": 0, "failed": 1},
                                       {"claimed": 0, "completed": 0, "continued": 0, "failed": 0}) == "degraded"
    assert status_evidence.cycle_state({"scanned": 0, "dispatched": 0, "failed": 0},
                                       {"claimed": 1, "completed": 0, "continued": 1, "failed": 0}) == "unknown"
    assert status_evidence.cycle_state({"scanned": 1000, "dispatched": 0, "failed": 0},
                                       {"claimed": 0, "completed": 0, "continued": 0, "failed": 0}) == "unknown"


def test_scheduler_cycle_requires_fresh_evidence_and_heartbeat(monkeypatch):
    now = int(datetime.now(timezone.utc).timestamp())

    class Connection:
        def __init__(self, observed):
            self.observed = observed

        def time(self):
            return now, 0

        def hgetall(self, _key):
            return {b"status": b"operational", b"observed_at": str(self.observed).encode()}

    health = {"checks": {"redis": {"status": "ok"}}}
    service = {"id": "workflow-scheduler", "status": "operational",
               "lastSeenAt": datetime.fromtimestamp(now, timezone.utc).isoformat()}
    payload = {"services": [service]}
    monkeypatch.setattr(public_status_workflow, "create_redis_client", lambda *_a, **_kw: Connection(now))
    public_status_workflow.attach_workflow_cycle_evidence(payload, health)
    assert service["evidenceSource"] == "workflow-cycle"
    assert public_status._monitor_measurements(payload)[-2]["source"] == "workflow-cycle"

    stale_service = {"id": "workflow-scheduler", "status": "operational"}
    monkeypatch.setattr(public_status_workflow, "create_redis_client", lambda *_a, **_kw: Connection(now - 121))
    public_status_workflow.attach_workflow_cycle_evidence({"services": [stale_service]}, health)
    assert "evidenceSource" not in stale_service

    missing_heartbeat = {"id": "workflow-scheduler", "status": "unknown"}
    monkeypatch.setattr(public_status_workflow, "create_redis_client", lambda *_a, **_kw: Connection(now))
    public_status_workflow.attach_workflow_cycle_evidence({"services": [missing_heartbeat]}, health)
    assert missing_heartbeat["status"] == "unknown"
