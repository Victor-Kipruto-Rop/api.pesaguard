"""RQ bridge for notification events consumed by the notifications worker."""

from __future__ import annotations

import logging
import os
from typing import Any, Dict

from pesaguard.infrastructure.cache.redis import create_redis_client

logger = logging.getLogger("pesaguard.notifications.event_queue")


def enqueue_notification_event(event: dict) -> Dict[str, Any]:
    """Queue a notification command without coupling business workers to providers."""
    if not isinstance(event, dict) or not event.get("event") or not event.get("tenant_id"):
        return {"status": "failed", "error": "invalid_notification_event"}
    try:
        import redis
        import rq

        from pesaguard.workers.rq_tasks import REDIS_URL, handle_job_failure

        queue = rq.Queue(
            name=os.getenv("NOTIFICATION_RQ_QUEUE_NAME", "notification_events"),
            connection=create_redis_client(REDIS_URL),
        )
        job = queue.enqueue(
            _process_notification_event,
            event,
            job_timeout=30,
            retry=rq.Retry(max=3, interval=[10, 30, 60]),
            on_failure=handle_job_failure,
        )
        return {"status": "queued", "job_id": job.id, "queue": queue.name}
    except Exception as exc:
        logger.error(
            "Failed to enqueue notification event (error_type=%s).",
            type(exc).__name__,
        )
        return {"status": "failed", "error": "notification_queue_unavailable"}


def _process_notification_event(event: dict) -> None:
    """Worker-owned adapter for the existing alerting service."""
    from pesaguard_backend_pipeline.alerting_service import AlertingService
    from pesaguard_backend_pipeline.tenant_settings import TenantSettingsStore

    tenant_id = str(event["tenant_id"])
    context = dict(event.get("context") or {})
    context["tenant_id"] = tenant_id
    AlertingService(tenant_settings=TenantSettingsStore().get(tenant_id)).handle_discrepancy(context)
