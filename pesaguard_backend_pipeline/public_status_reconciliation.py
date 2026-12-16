"""Bounded reconciliation evidence from committed consumer progress and broker lag."""

from __future__ import annotations

import logging
import os
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from datetime import datetime, timezone
from threading import Lock
from typing import Any

from pesaguard.infrastructure.cache.redis import create_redis_client
from pesaguard.workers.reconciliation.status_evidence import progress_key

logger = logging.getLogger("pesaguard.public_status_reconciliation")
_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="status-reconciliation-probe")
_lock = Lock()
_cache: dict[str, Any] = {"checked_at": 0.0, "result": None}


def _collect() -> dict[str, str]:
    from event_bus import query_broker_lag

    bootstrap = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "").strip()
    topic = os.getenv("KAFKA_TOPIC_TRANSACTIONS", "pesaguard.transactions.raw").strip()
    if not bootstrap or not topic:
        return {"status": "unknown"}
    group = "pesaguard-reconciliation-v2"
    lag_result = query_broker_lag(bootstrap, (topic,), (group,), timeout_ms=1500)
    partitions = lag_result.get(group, {})
    lag_values = [value for key, value in partitions.items() if key.startswith(topic + ":")]
    if not lag_values or any(not isinstance(value, int) or value < 0 for value in lag_values):
        return {"status": "unknown"}
    lag = sum(lag_values)
    connection = create_redis_client(
        os.getenv("REDIS_URL", "redis://localhost:6379/0"),
        socket_connect_timeout=1,
        socket_timeout=1,
    )
    record = connection.hgetall(progress_key())
    seconds = int(connection.time()[0])
    try:
        success = int(record.get(b"last_success_at", 0))
        failure = int(record.get(b"last_failure_at", 0))
    except (TypeError, ValueError):
        success = failure = 0
    if lag > 100 or failure > 0 and 0 <= seconds - failure <= 300:
        status = "degraded"
        observed = seconds
    elif lag == 0 and success > 0 and 0 <= seconds - success <= 120:
        status = "operational"
        observed = success
    else:
        status = "unknown"
        observed = seconds
    return {
        "status": status,
        "observedAt": datetime.fromtimestamp(observed, timezone.utc).isoformat().replace("+00:00", "Z"),
    }


def attach_reconciliation_evidence(payload: dict[str, Any], health: dict[str, Any]) -> dict[str, Any]:
    checks = health.get("checks")
    if not isinstance(checks, dict) or any(
        not isinstance(checks.get(name), dict) or checks[name].get("status") != "ok"
        for name in ("redis", "kafka")
    ):
        return payload
    service = next((item for item in payload.get("services", [])
                    if isinstance(item, dict) and item.get("id") == "reconciliation"), None)
    if service is None:
        return payload
    now = time.monotonic()
    with _lock:
        if _cache["result"] is not None and now - _cache["checked_at"] < 30:
            result = _cache["result"]
        else:
            try:
                result = _pool.submit(_collect).result(timeout=3)
            except FutureTimeoutError:
                logger.warning("Reconciliation status evidence timed out.")
                result = {"status": "unknown"}
            except Exception as exc:
                logger.warning("Reconciliation status evidence unavailable (%s).", type(exc).__name__)
                result = {"status": "unknown"}
            _cache["result"] = result
            _cache["checked_at"] = now
    status = result["status"]
    if status == "unknown":
        return payload
    if status == "operational" and service.get("status") != "operational":
        status = "unknown"
    service["status"] = status
    service["evidenceSource"] = "reconciliation-progress"
    if result.get("observedAt"):
        service["observedAt"] = result["observedAt"]
    return payload
