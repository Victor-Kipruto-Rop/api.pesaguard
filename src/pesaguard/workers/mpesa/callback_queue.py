"""RQ wake-up producer for the database-backed M-Pesa callback inbox."""

from __future__ import annotations

import logging
from typing import Any

from pesaguard.infrastructure.cache.redis import create_redis_client

logger = logging.getLogger("pesaguard.mpesa.callback_queue")
_JOB_ID = "mpesa-callback-inbox-drain"
_ACTIVE_STATUSES = {"queued", "started", "deferred", "scheduled"}


def enqueue_mpesa_callback_drain(*, limit: int = 50) -> dict[str, Any]:
    """Wake a worker without placing callback contents or tenant data in Redis."""
    try:
        import rq

        from pesaguard.workers.rq_tasks import REDIS_URL, RQ_QUEUE_NAME

        connection = create_redis_client(
            REDIS_URL,
            socket_connect_timeout=5,
            socket_timeout=5,
        )
        queue = rq.Queue(name=RQ_QUEUE_NAME, connection=connection)
        existing = queue.fetch_job(_JOB_ID)
        if existing is not None:
            status = existing.get_status(refresh=True)
            status = getattr(status, "value", status)
            if str(status).lower() in _ACTIVE_STATUSES:
                return {
                    "status": "queued",
                    "job_id": _JOB_ID,
                    "queue": RQ_QUEUE_NAME,
                }
            existing.delete(remove_from_queue=True)

        queue.enqueue(
            "api_core_jobs.drain_mpesa_callback_inbox",
            max(1, min(100, int(limit))),
            job_id=_JOB_ID,
            job_timeout=240,
            result_ttl=0,
            failure_ttl=60,
        )
        return {"status": "queued", "job_id": _JOB_ID, "queue": RQ_QUEUE_NAME}
    except Exception as error:
        logger.warning(
            "Unable to schedule M-Pesa callback inbox drain (error_type=%s)",
            type(error).__name__,
        )
        return {"status": "deferred", "error": "queue_unavailable"}
