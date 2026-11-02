"""Redis-backed liveness signals for background workers."""

from __future__ import annotations

import logging
import os
import threading

from redis_service import RedisService

logger = logging.getLogger("pesaguard.worker_health")

WORKER_HEARTBEAT_TTL_SECONDS = max(
    30,
    int(os.getenv("PESAGUARD_RUNTIME_WORKER_HEARTBEAT_TTL_SECONDS", "120")),
)
_redis_service: RedisService | None = None
_redis_lock = threading.Lock()


def worker_heartbeat_key(worker_name: str) -> str:
    if worker_name not in {"scheduler", "communications"}:
        raise ValueError("unsupported worker health name")
    return f"pesaguard:health:worker:{worker_name}"


def refresh_worker_heartbeat(worker_name: str) -> None:
    """Refresh an expiring heartbeat without interrupting background work."""
    global _redis_service
    try:
        if _redis_service is None:
            with _redis_lock:
                if _redis_service is None:
                    _redis_service = RedisService(
                        socket_connect_timeout=2,
                        socket_timeout=2,
                    )
        _redis_service.client().set(
            worker_heartbeat_key(worker_name),
            "running",
            ex=WORKER_HEARTBEAT_TTL_SECONDS,
        )
    except Exception:
        logger.warning(
            "worker_health.heartbeat_refresh_failed worker=%s",
            worker_name,
            exc_info=True,
        )
