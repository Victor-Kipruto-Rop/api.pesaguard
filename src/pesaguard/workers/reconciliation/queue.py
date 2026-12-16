"""RQ producer for tenant-scoped reconciliation requests."""

from __future__ import annotations

import hashlib
import logging
from typing import Any, Dict

from pesaguard.infrastructure.cache.redis import create_redis_client

logger = logging.getLogger("pesaguard.reconciliation.queue")


def enqueue_reconciliation_request(
    tenant_id: str,
    transaction_id: str,
    idempotency_key: str,
) -> Dict[str, Any]:
    """Queue a reconciliation request once for its tenant, transaction, and key."""
    try:
        import redis
        import rq

        from pesaguard.workers.rq_tasks import (
            REDIS_URL,
            RQ_QUEUE_NAME,
            handle_job_failure,
        )
    except ImportError as exc:
        logger.error(
            "RQ or Redis dependencies are unavailable for reconciliation (error_type=%s).",
            type(exc).__name__,
        )
        return {"status": "failed", "error": "queue_unavailable"}

    job_identity = hashlib.sha256(
        f"{tenant_id}\0{transaction_id}\0{idempotency_key}".encode("utf-8")
    ).hexdigest()
    job_id = f"reconciliation-{job_identity}"

    try:
        connection = create_redis_client(
            REDIS_URL,
            socket_connect_timeout=5,
            socket_timeout=5,
        )
        queue = rq.Queue(name=RQ_QUEUE_NAME, connection=connection)
        existing = queue.fetch_job(job_id)
        if existing is not None:
            return {"status": "queued", "job_id": job_id, "queue": RQ_QUEUE_NAME}

        enqueue_kwargs = {"job_id": job_id, "job_timeout": 300}
        retry = getattr(rq, "Retry", None)
        if retry is not None:
            enqueue_kwargs["retry"] = retry(max=3, interval=[10, 30, 60])
            callback = getattr(rq, "Callback", None)
            enqueue_kwargs["on_failure"] = (
                callback(handle_job_failure)
                if callback is not None
                else handle_job_failure
            )
        queue.enqueue(
            "api_core_jobs.process_reconciliation_request",
            tenant_id,
            transaction_id,
            **enqueue_kwargs,
        )
        return {"status": "queued", "job_id": job_id, "queue": RQ_QUEUE_NAME}
    except Exception as exc:
        logger.error(
            "Failed to enqueue reconciliation (tenant_id=%s, transaction_id=%s, error_type=%s).",
            tenant_id,
            transaction_id,
            type(exc).__name__,
        )
        return {"status": "failed", "error": "queue_unavailable"}


def enqueue_reconciliation_batch_run(
    tenant_id: str,
    run_id: str,
    idempotency_key: str,
) -> Dict[str, Any]:
    """Queue one bounded, persisted tenant batch run with a deterministic job ID."""
    try:
        import rq

        from pesaguard.workers.rq_tasks import (
            REDIS_URL,
            RQ_QUEUE_NAME,
            handle_job_failure,
        )
    except ImportError as exc:
        logger.error(
            "RQ or Redis dependencies are unavailable for reconciliation runs (error_type=%s).",
            type(exc).__name__,
        )
        return {"status": "failed", "error": "queue_unavailable"}

    job_identity = hashlib.sha256(
        f"{tenant_id}\0{run_id}\0{idempotency_key}".encode("utf-8")
    ).hexdigest()
    job_id = f"reconciliation-run-{job_identity}"
    try:
        connection = create_redis_client(
            REDIS_URL,
            socket_connect_timeout=5,
            socket_timeout=5,
        )
        queue = rq.Queue(name=RQ_QUEUE_NAME, connection=connection)
        existing = queue.fetch_job(job_id)
        if existing is not None:
            return {"status": "queued", "job_id": job_id, "queue": RQ_QUEUE_NAME}
        enqueue_kwargs = {"job_id": job_id, "job_timeout": 1800}
        retry = getattr(rq, "Retry", None)
        if retry is not None:
            enqueue_kwargs["retry"] = retry(max=3, interval=[10, 30, 60])
            callback = getattr(rq, "Callback", None)
            if callback is not None:
                enqueue_kwargs["on_failure"] = callback(handle_job_failure)
            else:
                enqueue_kwargs["on_failure"] = handle_job_failure
        queue.enqueue(
            "api_core_jobs.process_reconciliation_batch_run",
            tenant_id,
            run_id,
            **enqueue_kwargs,
        )
        return {"status": "queued", "job_id": job_id, "queue": RQ_QUEUE_NAME}
    except Exception as exc:
        logger.error(
            "Failed to enqueue reconciliation run (tenant_id=%s, run_id=%s, error_type=%s).",
            tenant_id,
            run_id,
            type(exc).__name__,
        )
        return {"status": "failed", "error": "queue_unavailable"}
