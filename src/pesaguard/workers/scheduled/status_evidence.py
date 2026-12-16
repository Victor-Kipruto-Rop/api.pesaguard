"""Short-lived, aggregate evidence that the workflow scheduler finished a cycle."""

from __future__ import annotations

import logging
import os
from typing import Any

from pesaguard.infrastructure.cache.redis import create_redis_client

logger = logging.getLogger("pesaguard.workflow_status")


def cycle_key() -> str:
    environment = os.getenv("PESAGUARD_ENVIRONMENT", "development").strip().lower()
    return f"pesaguard:status:workflow-cycle:{environment}"


def cycle_state(
    due_stats: dict[str, Any],
    run_stats: dict[str, Any],
    *other_stats: dict[str, Any],
) -> str:
    """A clean idle cycle proves the dispatcher ran; active or bounded work stays unknown."""
    results = (due_stats, run_stats, *other_stats)
    if any(not isinstance(item, dict) for item in results):
        return "unknown"
    if any(isinstance(item.get("failed"), int) and item["failed"] > 0 for item in results):
        return "degraded"
    if any(item.get("failed") is not None and not isinstance(item["failed"], int) for item in results):
        return "unknown"
    if any(field not in due_stats for field in ("scanned", "dispatched", "failed")):
        return "unknown"
    if any(field not in run_stats for field in ("claimed", "completed", "continued", "failed")):
        return "unknown"
    batch = max(1, min(500, int(os.getenv("PESAGUARD_WORKFLOW_SCHEDULER_BATCH", "100"))))
    if (due_stats.get("dispatched", 0) >= batch
            or due_stats.get("scanned", 0) >= max(1000, min(10000, batch * 10))
            or run_stats.get("claimed", 0) >= 5
            or run_stats["claimed"] > run_stats["completed"] + run_stats["continued"] + run_stats["failed"]
            or run_stats.get("continued", 0) > 0):
        return "unknown"
    if any(item.get("eligible", 0) > 0 and item.get("status") not in {"queued", "enqueued"}
           for item in other_stats):
        return "unknown"
    return "operational"


def record_cycle(state: str) -> None:
    """Write only the outcome and server timestamp; monitoring must not stop work."""
    if state not in {"operational", "degraded", "unknown"}:
        return
    try:
        connection = create_redis_client(
            os.getenv("REDIS_URL", "redis://localhost:6379/0"),
            socket_connect_timeout=1,
            socket_timeout=1,
        )
        seconds = int(connection.time()[0])
        with connection.pipeline() as pipeline:
            pipeline.hset(cycle_key(), mapping={"status": state, "observed_at": seconds})
            pipeline.expire(cycle_key(), 180)
            pipeline.execute()
    except Exception as exc:
        logger.warning("Workflow cycle evidence write failed (%s).", type(exc).__name__)
