"""Webhook processing evidence from durable M-Pesa and verified Resend events."""

from __future__ import annotations

import logging
import os
from datetime import datetime, timezone
from typing import Any

from pesaguard.infrastructure.cache.redis import create_redis_client
from pesaguard.workers.status_webhook_evidence import progress_key

logger = logging.getLogger("pesaguard.public_status_webhooks")


def _recent(record: dict[bytes, bytes], field: str, now: int, ttl: int) -> int:
    try:
        value = int(record.get(field.encode(), 0))
    except (TypeError, ValueError):
        return 0
    return value if value > 0 and 0 <= now - value <= ttl else 0


def attach_webhook_evidence(payload: dict[str, Any], health: dict[str, Any]) -> dict[str, Any]:
    if not os.getenv("REDIS_URL"):
        return payload
    checks = health.get("checks")
    redis_check = checks.get("redis") if isinstance(checks, dict) else None
    if not isinstance(redis_check, dict) or redis_check.get("status") != "ok":
        return payload
    services = {item.get("id"): item for item in payload.get("services", []) if isinstance(item, dict)}
    service = services.get("webhooks")
    if service is None:
        return payload
    try:
        connection = create_redis_client(
            os.getenv("REDIS_URL", "redis://localhost:6379/0"),
            socket_connect_timeout=1,
            socket_timeout=1,
        )
        record = connection.hgetall(progress_key())
        now = int(connection.time()[0])
        mpesa_success = _recent(record, "last_mpesa_success_at", now, 120)
        resend_success = _recent(record, "last_resend_success_at", now, 120)
        failure = any(_recent(record, f"last_{provider}_failure_at", now, 300)
                      for provider in ("mpesa", "resend"))
        saturated = bool(_recent(record, "last_mpesa_saturated_at", now, 120))
        queue_status = services.get("transaction-processing", {}).get("status")
        if queue_status == "outage":
            status = "outage"
        elif failure or queue_status == "degraded":
            status = "degraded"
        elif (mpesa_success and resend_success and not saturated
              and queue_status == "operational" and service.get("status") == "operational"):
            status = "operational"
        else:
            return payload
        observed = min(mpesa_success, resend_success) if status == "operational" else now
        service["status"] = status
        service["evidenceSource"] = "webhook-progress"
        service["observedAt"] = datetime.fromtimestamp(observed, timezone.utc).isoformat().replace("+00:00", "Z")
    except Exception as exc:
        logger.warning("Webhook status evidence unavailable (%s).", type(exc).__name__)
    return payload
