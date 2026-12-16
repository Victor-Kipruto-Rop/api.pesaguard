"""RQ producer for M-Pesa integration verification."""

from __future__ import annotations

import logging
from typing import Any, Dict

from pesaguard.infrastructure.cache.redis import create_redis_client

logger = logging.getLogger("pesaguard.mpesa.queue")


def enqueue_mpesa_verification(
    tenant_id: str,
    integration_id: str,
    verification_id: str,
) -> Dict[str, Any]:
    """Queue an identifier-only verification job; credentials remain in storage."""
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
            "RQ or Redis is unavailable for M-Pesa verification (error_type=%s).",
            type(exc).__name__,
        )
        return {"status": "failed", "error": "queue_unavailable"}

    job_id = f"mpesa-verification-{verification_id}"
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

        enqueue_kwargs: Dict[str, Any] = {
            "job_id": job_id,
            "job_timeout": 90,
        }
        retry = getattr(rq, "Retry", None)
        if retry is not None:
            enqueue_kwargs["retry"] = retry(max=3, interval=[10, 30, 60])
            callback = getattr(rq, "Callback", None)
            if callback is not None:
                enqueue_kwargs["on_failure"] = callback(handle_job_failure)
        queue.enqueue(
            "api_core_jobs.verify_mpesa_integration",
            tenant_id,
            integration_id,
            verification_id,
            **enqueue_kwargs,
        )
        return {"status": "queued", "job_id": job_id, "queue": RQ_QUEUE_NAME}
    except Exception as exc:
        logger.error(
            "Failed to queue M-Pesa verification (tenant_id=%s, integration_id=%s, error_type=%s).",
            tenant_id,
            integration_id,
            type(exc).__name__,
        )
        return {"status": "failed", "error": "queue_unavailable"}
