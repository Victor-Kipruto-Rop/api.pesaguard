"""Aggregate import outcomes for short-lived public service evidence."""

from __future__ import annotations

import logging
import os
from collections.abc import Iterable, Mapping

from pesaguard.infrastructure.cache.redis import create_redis_client

logger = logging.getLogger("pesaguard.ingestion_status")


def import_progress_key() -> str:
    environment = os.getenv("PESAGUARD_ENVIRONMENT", "development").strip().lower()
    return f"pesaguard:status:import-progress:{environment}"


def record_import_outcomes(processed: Iterable[Mapping[str, object]]) -> None:
    """Record only terminal outcome times, never import or tenant identifiers."""
    statuses = {item.get("status") for item in processed if isinstance(item, Mapping)}
    outcome = "failure" if "failed" in statuses else "success" if "completed" in statuses else None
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
            pipeline.hset(import_progress_key(), f"last_{outcome}_at", seconds)
            pipeline.expire(import_progress_key(), 600)
            pipeline.execute()
    except Exception as exc:
        # An observability outage cannot change import completion or retry state.
        logger.warning("Import status evidence write failed (%s).", type(exc).__name__)
