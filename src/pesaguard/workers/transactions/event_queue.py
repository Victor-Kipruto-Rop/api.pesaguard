"""RQ producer and publisher for transaction events."""

from __future__ import annotations

import logging
from typing import Any, Dict

from pesaguard.infrastructure.cache.redis import create_redis_client

logger = logging.getLogger("pesaguard.transactions.event_queue")


def publish_transaction_event_job(topic: str, payload: dict) -> None:
    """Worker job that publishes one transaction event to the configured broker."""
    from pesaguard_backend_pipeline.producer import publish_transaction_event

    publish_transaction_event(topic, payload)


def enqueue_transaction_event(topic: str, payload: dict) -> Dict[str, Any]:
    """Queue one transaction event for asynchronous broker publishing."""
    if not isinstance(payload, dict):
        logger.error(
            "Invalid transaction payload provided for enqueueing: %s",
            type(payload),
        )
        return {"status": "failed", "error": "invalid_payload_type"}

    try:
        import redis
        import rq
    except ImportError as exc:
        logger.error(
            "RQ or Redis dependencies missing in runtime environment: %s",
            exc,
        )
        return {
            "status": "failed",
            "error": "rq or redis package not installed",
            "details": str(exc),
        }

    try:
        queue_type = rq.Queue
    except (AttributeError, ImportError) as exc:
        logger.error(
            "RQ dependency missing or incompatible in runtime environment: %s",
            exc,
        )
        return {
            "status": "failed",
            "error": "rq or redis package not installed",
            "details": str(exc),
        }

    try:
        from pesaguard.workers.rq_tasks import (
            REDIS_URL,
            RQ_QUEUE_NAME,
            handle_job_failure,
        )

        connection = create_redis_client(
            REDIS_URL,
            socket_connect_timeout=5,
            socket_timeout=5,
        )
        queue = queue_type(name=RQ_QUEUE_NAME, connection=connection)
        enqueue_kwargs: Dict[str, Any] = {"job_timeout": 30}
        retry = getattr(rq, "Retry", None)
        if retry is not None:
            enqueue_kwargs["retry"] = retry(max=3, interval=[10, 30, 60])
            callback = getattr(rq, "Callback", None)
            enqueue_kwargs["on_failure"] = (
                callback(handle_job_failure)
                if callback is not None
                else handle_job_failure
            )

        job = queue.enqueue(
            publish_transaction_event_job,
            topic,
            payload,
            **enqueue_kwargs,
        )
        transaction_id = payload.get("TransID", "unknown")
        logger.info(
            "Enqueued transaction event job_id=%s trans_id=%s to queue=%s",
            job.id,
            transaction_id,
            RQ_QUEUE_NAME,
        )
        return {
            "status": "queued",
            "job_id": job.id,
            "queue": RQ_QUEUE_NAME,
        }
    except Exception as exc:
        logger.exception("Failed to enqueue transaction event to Redis: %s", exc)
        return {"status": "failed", "error": str(exc)}
