"""Short-lived aggregate outcome evidence for the Kafka reconciliation consumer."""

from __future__ import annotations

import logging
import os

from pesaguard.infrastructure.cache.redis import create_redis_client

logger = logging.getLogger("pesaguard.reconciliation_status")


def progress_key() -> str:
    environment = os.getenv("PESAGUARD_ENVIRONMENT", "development").strip().lower()
    return f"pesaguard:status:reconciliation-progress:{environment}"


def record_batch_outcome(processed: int, failed: int) -> None:
    """Record the batch outcome after offset commits; never include event data."""
    outcome = "failure" if failed > 0 else "success" if processed > 0 else None
    if outcome is None:
        return
    try:
        connection = create_redis_client(
            os.getenv("REDIS_URL", "redis://localhost:6379/0"),
            socket_connect_timeout=1,
            socket_timeout=1,
        )
        seconds = int(connection.time()[0])
        with connection.pipeline() as pipeline:
            pipeline.hset(progress_key(), f"last_{outcome}_at", seconds)
            pipeline.expire(progress_key(), 600)
            pipeline.execute()
    except Exception as exc:
        logger.warning("Reconciliation status evidence write failed (%s).", type(exc).__name__)
