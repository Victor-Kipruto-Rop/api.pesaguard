"""Aggregate outcomes from authenticated provider webhook processing."""

from __future__ import annotations

import logging
import os

from pesaguard.infrastructure.cache.redis import create_redis_client

logger = logging.getLogger("pesaguard.webhook_status")
_SOURCES = frozenset({"mpesa", "resend"})


def progress_key() -> str:
    environment = os.getenv("PESAGUARD_ENVIRONMENT", "development").strip().lower()
    return f"pesaguard:status:webhook-progress:{environment}"


def record_webhook_outcome(source: str, outcome: str, *, saturated: bool = False) -> None:
    """Write server timestamps only after durable, authenticated processing."""
    if source not in _SOURCES or outcome not in {"success", "failure", "unknown"}:
        return
    if outcome == "unknown" and not saturated:
        return
    if not os.getenv("REDIS_URL"):
        return
    try:
        connection = create_redis_client(
            os.getenv("REDIS_URL", "redis://localhost:6379/0"),
            socket_connect_timeout=1,
            socket_timeout=1,
        )
        seconds = int(connection.time()[0])
        with connection.pipeline() as pipeline:
            if outcome != "unknown":
                pipeline.hset(progress_key(), f"last_{source}_{outcome}_at", seconds)
            if saturated:
                pipeline.hset(progress_key(), "last_mpesa_saturated_at", seconds)
            pipeline.expire(progress_key(), 600)
            pipeline.execute()
    except Exception as exc:
        logger.warning("Webhook status evidence write failed (%s).", type(exc).__name__)
