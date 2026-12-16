"""RQ producer for durable transaction-outbox delivery."""

from __future__ import annotations

import logging
from typing import Any, Dict

from pesaguard.infrastructure.cache.redis import create_redis_client

logger = logging.getLogger("pesaguard.transactions.outbox_queue")
_JOB_ID = "transaction-outbox-drain"
_ACTIVE_STATUSES = {"queued", "started", "deferred", "scheduled"}


def enqueue_transaction_outbox_drain() -> Dict[str, Any]:
    """Schedule an outbox drain without putting durable event data in Redis."""
    try:
        import redis
        import rq

        from pesaguard.workers.rq_tasks import (
            REDIS_URL,
            RQ_QUEUE_NAME,
            drain_transaction_outbox,
        )

        queue = rq.Queue(
            name=RQ_QUEUE_NAME,
            connection=create_redis_client(
                REDIS_URL,
                socket_connect_timeout=5,
                socket_timeout=5,
            ),
        )
        existing = queue.fetch_job(_JOB_ID)
        if existing is not None:
            status = existing.get_status(refresh=True)
            status = getattr(status, "value", status)
            if str(status).lower() in _ACTIVE_STATUSES:
                return {"status": "queued", "job_id": _JOB_ID, "queue": RQ_QUEUE_NAME}
            existing.delete(remove_from_queue=True)

        queue.enqueue(
            drain_transaction_outbox,
            job_id=_JOB_ID,
            job_timeout=60,
            result_ttl=0,
            failure_ttl=60,
        )
        return {"status": "queued", "job_id": _JOB_ID, "queue": RQ_QUEUE_NAME}
    except Exception as error:
        logger.warning(
            "Unable to schedule transaction outbox drain (error_type=%s)",
            type(error).__name__,
        )
        return {"status": "deferred", "error": "queue_unavailable"}
