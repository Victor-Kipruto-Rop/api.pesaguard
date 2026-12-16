"""Read completed scheduler cycles without exposing tenant or job details."""

from __future__ import annotations

import logging
import os
from datetime import datetime, timezone
from typing import Any

from pesaguard.infrastructure.cache.redis import create_redis_client
from pesaguard.workers.scheduled.status_evidence import cycle_key

logger = logging.getLogger("pesaguard.public_status_workflow")


def attach_workflow_cycle_evidence(payload: dict[str, Any], health: dict[str, Any]) -> dict[str, Any]:
    checks = health.get("checks")
    redis_check = checks.get("redis") if isinstance(checks, dict) else None
    if not isinstance(redis_check, dict) or redis_check.get("status") != "ok":
        return payload
    service = next((item for item in payload.get("services", [])
                    if isinstance(item, dict) and item.get("id") == "workflow-scheduler"), None)
    if service is None:
        return payload
    try:
        connection = create_redis_client(
            os.getenv("REDIS_URL", "redis://localhost:6379/0"),
            socket_connect_timeout=1,
            socket_timeout=1,
        )
        record = connection.hgetall(cycle_key())
        status = record.get(b"status", b"").decode("ascii")
        observed_seconds = int(record.get(b"observed_at", 0))
        now_seconds = int(connection.time()[0])
        if status not in {"operational", "degraded", "unknown"} or not 0 <= now_seconds - observed_seconds <= 120:
            return payload
        heartbeat_status = service.get("status")
        if heartbeat_status == "outage":
            status = "outage"
        elif heartbeat_status == "degraded" and status == "operational":
            status = "degraded"
        elif status == "operational" and heartbeat_status != "operational":
            status = "unknown"
        service["status"] = status
        service["evidenceSource"] = "workflow-cycle"
        service["observedAt"] = datetime.fromtimestamp(
            observed_seconds, timezone.utc
        ).isoformat().replace("+00:00", "Z")
    except Exception as exc:
        logger.warning("Workflow cycle evidence unavailable (%s).", type(exc).__name__)
    return payload
