"""Bounded, aggregate RQ readiness evidence for the public status contract.

Only queue and worker metadata are read. No job payloads or tenant records leave
the queue system, and active work is not mistaken for completed work.
"""

from __future__ import annotations

import logging
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from datetime import datetime, timezone
from threading import Lock
from typing import Any

logger = logging.getLogger("pesaguard.public_status_rq")
_cache_lock = Lock()
_cache: dict[str, Any] = {"checked_at": 0.0, "observed_at": None, "result": None}
_QUEUE_NAME = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_probe_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="status-rq-probe")


def _queue_names() -> dict[str, tuple[str, ...]]:
    transaction = os.getenv("RQ_QUEUE_NAME", "transaction_events")
    import_queue = os.getenv("IMPORT_QUEUE_NAME", "batch_imports")
    notification = os.getenv("NOTIFICATION_RQ_QUEUE_NAME", "notification_events")
    names = (transaction, import_queue, notification)
    if any(not _QUEUE_NAME.fullmatch(name) for name in names):
        raise ValueError("invalid RQ queue name")
    return {
        "transaction-ingestion": (import_queue,),
        "transaction-processing": (transaction,),
        "background-processing": tuple(dict.fromkeys((
            "critical_alerts", transaction, "webhooks", notification,
            import_queue, "default",
        ))),
    }


def _collect() -> dict[str, dict[str, str]]:
    from rq import Queue, Worker
    from rq.registry import FailedJobRegistry, StartedJobRegistry
    from pesaguard.infrastructure.cache.redis import create_redis_client
    from pesaguard.workers.status_reporting_rq import progress_key
    from pesaguard.workers.ingestion.status_evidence import import_progress_key

    connection = create_redis_client(
        os.getenv("REDIS_URL", "redis://localhost:6379/0"),
        socket_connect_timeout=1,
        socket_timeout=1,
    )
    workers = Worker.all(connection=connection)
    redis_now = int(connection.time()[0])
    subscribed: dict[str, list[Any]] = {}
    for worker in workers:
        for name in worker.queue_names():
            subscribed.setdefault(name, []).append(worker)
    names_by_service = _queue_names()
    queue_states: dict[str, tuple[str, int]] = {}
    for name in set().union(*names_by_service.values()):
        queue = Queue(name=name, connection=connection)
        pending = queue.count
        failed = FailedJobRegistry(queue=queue).count
        started = StartedJobRegistry(queue=queue).count
        progress = connection.hgetall(progress_key(name))
        try:
            last_success = int(progress.get(b"last_success_at", 0))
            last_failure = int(progress.get(b"last_failure_at", 0))
        except (TypeError, ValueError):
            last_success = last_failure = 0
        recent_success = last_success > 0 and 0 <= redis_now - last_success <= 120
        recent_failure = last_failure > 0 and 0 <= redis_now - last_failure <= 300
        queue_workers = subscribed.get(name, [])
        if not queue_workers:
            state = "outage"
        elif failed or recent_failure or pending > 100:
            state = "degraded"
        elif pending:
            state = "unknown"
        elif started or not any(worker.get_state() == "idle" for worker in queue_workers):
            state = "operational" if recent_success else "unknown"
        else:
            state = "operational"
        observed_seconds = last_success if state == "operational" and (started or not any(
            worker.get_state() == "idle" for worker in queue_workers
        )) else redis_now
        queue_states[name] = (state, observed_seconds)
    result = {}
    for service_id, names in names_by_service.items():
        states = {queue_states[name][0] for name in names}
        status = next(
            (state for state in ("outage", "degraded", "unknown") if state in states),
            "operational",
        )
        observed_seconds = min(queue_states[name][1] for name in names) if status == "operational" else redis_now
        if service_id == "transaction-ingestion":
            progress = connection.hgetall(import_progress_key())
            try:
                last_success = int(progress.get(b"last_success_at", 0))
                last_failure = int(progress.get(b"last_failure_at", 0))
            except (TypeError, ValueError):
                last_success = last_failure = 0
            if status == "operational":
                if 0 <= redis_now - last_failure <= 300 and last_failure > 0:
                    status = "degraded"
                elif 0 <= redis_now - last_success <= 120 and last_success > 0:
                    observed_seconds = last_success
                else:
                    status = "unknown"
        result[service_id] = {
            "status": status,
            "observedAt": datetime.fromtimestamp(observed_seconds, timezone.utc).isoformat().replace("+00:00", "Z"),
        }
    return result


def attach_rq_evidence(payload: dict[str, Any], health: dict[str, Any]) -> dict[str, Any]:
    """Promote idle queues only when registered workers and clean registries agree."""
    checks = health.get("checks")
    redis_check = checks.get("redis") if isinstance(checks, dict) else None
    if not isinstance(redis_check, dict) or redis_check.get("status") != "ok":
        return payload
    now_mono = time.monotonic()
    with _cache_lock:
        cached = _cache["result"]
        if cached is not None and now_mono - _cache["checked_at"] < 30:
            result = cached
            observed_at = _cache["observed_at"]
        else:
            try:
                result = _probe_pool.submit(_collect).result(timeout=2)
            except FutureTimeoutError:
                logger.warning("RQ status evidence timed out.")
                result = {}
            except Exception as exc:
                logger.warning("RQ status evidence unavailable (%s).", type(exc).__name__)
                result = {}
            _cache["result"] = result
            _cache["checked_at"] = now_mono
            observed_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            _cache["observed_at"] = observed_at
    by_id = {service.get("id"): service for service in payload.get("services", []) if isinstance(service, dict)}
    for service_id, evidence in result.items():
        service = by_id.get(service_id)
        if service is not None:
            status = evidence["status"] if isinstance(evidence, dict) else evidence
            heartbeat_status = service.get("status")
            if heartbeat_status == "outage":
                status = "outage"
            elif heartbeat_status == "degraded" and status == "operational":
                status = "degraded"
            elif status == "operational" and heartbeat_status != "operational":
                status = "unknown"
            service["status"] = status
            service["evidenceSource"] = "import-outcome" if service_id == "transaction-ingestion" else "rq-queue"
            service["observedAt"] = evidence.get("observedAt", observed_at) if isinstance(evidence, dict) else observed_at
    return payload
