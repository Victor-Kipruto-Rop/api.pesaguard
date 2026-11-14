from __future__ import annotations

from datetime import date, datetime, timezone
from decimal import Decimal
from typing import Any, Mapping
import uuid

from topics import TOPIC_COMMUNICATION_AUDIT, TOPIC_NOTIFICATION_EVENTS, TOPIC_NOTIFICATION_STATUS

NOTIFICATION_EVENT_TOPIC = TOPIC_NOTIFICATION_EVENTS
NOTIFICATION_STATUS_TOPIC = TOPIC_NOTIFICATION_STATUS
COMMUNICATION_AUDIT_TOPIC = TOPIC_COMMUNICATION_AUDIT

def _json_safe(value: Any) -> Any:
    """Normalize financial and timestamp values before publishing JSON events."""
    if isinstance(value, Decimal):
        return format(value, "f")
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, Mapping):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(item) for item in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


SUPPORTED_NOTIFICATION_EVENTS = frozenset({
    "transaction.received",
    "transaction.completed",
    "transaction.failed",
    "transaction.pending",
    "transaction.reversed",
    "transaction.refunded",
    "transaction.duplicate",
    "transaction.mismatch",
    "reconciliation.exception_created",
    "reconciliation.exception_resolved",
    "reconciliation.completed",
    "report.ready",
    "fraud.suspected",
    "fraud.confirmed",
    "fraud.blocked",
    "security.mfa_required",
    "provider.degraded",
    "provider.failed",
})


def build_notification_event(
    event: str,
    *,
    tenant_id: str,
    recipient: str | None = None,
    context: Mapping[str, Any] | None = None,
    correlation_id: str | None = None,
    trace_id: str | None = None,
    event_id: str | None = None,
) -> dict[str, Any]:
    if event not in SUPPORTED_NOTIFICATION_EVENTS:
        raise ValueError(f"unsupported notification event: {event}")
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        raise ValueError("tenant_id must be a non-empty string")
    normalized_event_id = str(event_id).strip() if event_id is not None else f"evt_{uuid.uuid4().hex}"
    if not normalized_event_id or len(normalized_event_id) > 128:
        raise ValueError("event_id must contain 1 to 128 characters")
    payload = {
        "event": event,
        "event_id": normalized_event_id,
        "tenant_id": tenant_id.strip(),
        "recipient": recipient.strip() if isinstance(recipient, str) and recipient.strip() else None,
        "context": _json_safe(dict(context or {})),
        "correlation_id": correlation_id,
        "trace_id": trace_id,
        "occurred_at": datetime.now(timezone.utc).isoformat(),
        "schema_version": 1,
    }
    return payload


def discrepancy_notification_event(evaluation: Mapping[str, Any], tenant_id: str, recipient: str | None = None) -> dict[str, Any]:
    status = str(evaluation.get("status") or "needs_review")
    event = "reconciliation.exception_created" if status in {"needs_review", "missing_payment"} else "transaction.mismatch"
    return build_notification_event(
        event,
        tenant_id=tenant_id,
        recipient=recipient,
        context=dict(evaluation),
        correlation_id=str(evaluation.get("trans_id") or ""),
    )


def transaction_notification_event(transaction: Mapping[str, Any], tenant_id: str, event: str = "transaction.received", recipient: str | None = None) -> dict[str, Any]:
    return build_notification_event(event, tenant_id=tenant_id, recipient=recipient, context=dict(transaction), correlation_id=str(transaction.get("trans_id") or ""))


def fraud_notification_event(finding: Mapping[str, Any], tenant_id: str, event: str = "fraud.suspected", recipient: str | None = None) -> dict[str, Any]:
    return build_notification_event(event, tenant_id=tenant_id, recipient=recipient, context=dict(finding), correlation_id=str(finding.get("transaction_id") or finding.get("trans_id") or ""))


def security_notification_event(details: Mapping[str, Any], tenant_id: str, event: str = "security.mfa_required") -> dict[str, Any]:
    return build_notification_event(event, tenant_id=tenant_id, context=dict(details), recipient=details.get("recipient"))


def reconciliation_notification_event(evaluation: Mapping[str, Any], tenant_id: str, resolved: bool = False, recipient: str | None = None) -> dict[str, Any]:
    return discrepancy_notification_event({**evaluation, "status": "resolved" if resolved else evaluation.get("status")}, tenant_id, recipient=recipient)


def publish_notification_event(payload: Mapping[str, Any], topic: str = NOTIFICATION_EVENT_TOPIC) -> bool:
    """Publish a recipient-addressed event after its source transaction commits.

    The explicit recipient is a PesaGuard user ID, not a tenant ID or a device
    token. Without it the helper refuses publication rather than broadcasting
    operational details to every user in a tenant.
    """
    import logging

    tenant_id = str(payload.get("tenant_id") or "").strip()
    recipient = str(payload.get("recipient") or "").strip()
    event_id = str(payload.get("event_id") or "").strip()
    if not tenant_id or not recipient or not event_id:
        logging.getLogger("pesaguard.communications").warning(
            "recipient-addressed notification event rejected: tenant, recipient and event_id are required"
        )
        return False
    try:
        from ..producer import _producer_manager

        producer = _producer_manager.get_producer()
        future = producer.send(
            topic,
            key=event_id.encode("utf-8"),
            value=_json_safe({**dict(payload), "recipient_user_id": recipient, "delivery_channel": "multi"}),
            headers=[("tenant_id", tenant_id.encode("utf-8"))],
        )
        # Do not report success until the broker acknowledges the durable write.
        future.get(timeout=10)
        return True
    except Exception:
        logging.getLogger("pesaguard.communications").exception(
            "notification event publication failed; source workflow must retain/retry its outbox event"
        )
        return False


# --- notification lifecycle event sourcing -----------------------------------

NOTIFICATION_LIFECYCLE_EVENTS = frozenset({
    "notification.created",
    "notification.queued",
    "notification.provider_accepted",
    "notification.submitted",
    "notification.delivered",
    "notification.opened",
    "notification.clicked",
    "notification.failed",
    "notification.expired",
    "notification.rejected",
    "notification.cancelled",
    "notification.retrying",
    "notification.dead_lettered",
})


def build_status_event(
    status: str,
    *,
    notification_id: str,
    tenant_id: str,
    provider: str | None = None,
    provider_message_id: str | None = None,
    correlation_id: str | None = None,
    trace_id: str | None = None,
) -> dict[str, Any]:
    """Build a `notification.*` lifecycle event for downstream subscribers."""
    event_name = f"notification.{status}"
    if event_name == "notification.accepted":
        event_name = "notification.provider_accepted"
    elif event_name == "notification.dead_letter":
        event_name = "notification.dead_lettered"
    if event_name not in NOTIFICATION_LIFECYCLE_EVENTS:
        event_name = f"notification.{status}"
    return {
        "event": event_name,
        "notification_id": notification_id,
        "tenant_id": tenant_id,
        "provider": provider,
        "provider_message_id": provider_message_id,
        "status": status,
        "correlation_id": correlation_id,
        "trace_id": trace_id,
        "occurred_at": datetime.now(timezone.utc).isoformat(),
        "schema_version": 1,
    }


def publish_status_event(payload: Mapping[str, Any], topic: str = NOTIFICATION_STATUS_TOPIC) -> bool:
    """Best-effort Kafka publication; communications never block on Kafka.

    Returns True when the event was published. Failures are logged and
    swallowed so financial processing and webhook handling stay healthy even
    when the event bus is down.
    """
    try:
        import logging

        from ..producer import _producer_manager

        producer = _producer_manager.get_producer()
        tenant_id = str(payload.get("tenant_id") or "default")
        key = str(payload.get("notification_id") or "").encode("utf-8") or None
        producer.send(topic, key=key, value=dict(payload), headers=[("tenant_id", tenant_id.encode("utf-8"))])
        return True
    except Exception:
        try:
            logging.getLogger("pesaguard.communications").debug(
                "notification status event not published (Kafka unavailable)", exc_info=True
            )
        except Exception:
            pass
        return False

def publish_tenant_notification_event(session, payload: Mapping[str, Any], topic: str = NOTIFICATION_EVENT_TOPIC) -> dict[str, Any]:
    """Fan out one committed business event only to explicitly selected tenant users.

    Call after the source business transaction commits. Per-recipient Kafka keys
    and downstream idempotency keep retries safe without tenant-wide broadcasts.
    """
    tenant_id = str(payload.get("tenant_id") or "").strip()
    event_id = str(payload.get("event_id") or "").strip()
    if not tenant_id or not event_id or not payload.get("event"):
        raise ValueError("tenant_id, event_id and event are required")
    from .notification_engine import TenantNotificationSettings

    settings = session.query(TenantNotificationSettings).filter_by(tenant_id=tenant_id).one_or_none()
    if settings is None or not settings.enabled:
        return {"status": "skipped", "reason": "tenant_notifications_disabled", "recipient_count": 0}
    recipients = list(dict.fromkeys(
        value.strip() for value in (settings.recipient_user_ids or [])
        if isinstance(value, str) and value.strip()
    ))
    if not recipients:
        return {"status": "skipped", "reason": "no_configured_recipients", "recipient_count": 0}
    published = 0
    for user_id in recipients:
        recipient_event = {
            **dict(payload),
            "recipient": user_id,
            "recipient_user_id": user_id,
            "delivery_channel": "multi",
        }
        if not publish_notification_event(recipient_event, topic=topic):
            raise RuntimeError(f"notification event publish failed for tenant recipient {user_id}")
        published += 1
    return {"status": "queued", "recipient_count": published}
