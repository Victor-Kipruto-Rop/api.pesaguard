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
        job = queue.enqueue(process_queued_imports, job_timeout=300)
        return {"status": "queued", "job_id": job.id}
    except Exception as exc:
        logger.exception("Failed to enqueue batch import drain: %s", exc)
        return {"status": "failed", "error": str(exc)}
