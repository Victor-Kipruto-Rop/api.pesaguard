"""RQ producer for bounded batch-import drains."""

from __future__ import annotations

import logging
import os
from typing import Any, Dict

from pesaguard.infrastructure.cache.redis import create_redis_client

logger = logging.getLogger("pesaguard.ingestion.queue")


def enqueue_batch_import_drain() -> Dict[str, Any]:
    """Queue one bounded import drain for cron or systemd execution."""
    try:
        import redis
        import rq

        from pesaguard.modules.transactions.application.batch_ingestion import (
            process_queued_imports,
        )
        from pesaguard.workers.rq_tasks import REDIS_URL

        queue = rq.Queue(
            name=os.getenv("IMPORT_QUEUE_NAME", "batch_imports"),
            connection=create_redis_client(REDIS_URL),
        )
        job_id = "batch-import-drain"
        existing = queue.fetch_job(job_id)
        if existing is not None:
            status = existing.get_status(refresh=True)
            if status in {"queued", "started", "deferred", "scheduled"}:
                return {"status": "queued", "job_id": job_id}
            existing.delete()

        enqueue_kwargs = {"job_id": job_id, "job_timeout": 300}
        retry = getattr(rq, "Retry", None)
        if retry is not None:
            enqueue_kwargs["retry"] = retry(max=3, interval=[10, 30, 60])
            callback = getattr(rq, "Callback", None)
            if callback is not None:
                from pesaguard.workers.rq_tasks import handle_job_failure

                enqueue_kwargs["on_failure"] = callback(handle_job_failure)
        job = queue.enqueue(process_queued_imports, **enqueue_kwargs)
        return {"status": "queued", "job_id": job.id}
    except Exception as exc:
        logger.error(
            "Failed to enqueue batch import drain (error_type=%s).",
            type(exc).__name__,
        )
        return {"status": "failed", "error": "queue_unavailable"}
