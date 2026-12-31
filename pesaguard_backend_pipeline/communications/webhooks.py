from __future__ import annotations

import hashlib
import hmac
import json
import os
import uuid
from datetime import datetime, timezone
from typing import Any, Mapping

from sqlalchemy import event as sa_event
from sqlalchemy.orm import Session

from models import EmailNotification

from .core.enums import NotificationStatus
from .models import CommunicationDeliveryReport, CommunicationNotification, CommunicationWebhookEvent
from .core.state_machine import transition


def _record_security_event() -> None:
    try:
        from metrics import record_security_event
        record_security_event()
    except Exception:
        pass


def verify_signature(raw_body: bytes, signature: str | None, secret: str) -> None:
    if not secret:
        _record_security_event()
        raise ValueError("webhook secret is not configured")
    if not signature:
        _record_security_event()
        raise ValueError("webhook signature is required")
    provided = signature.removeprefix("sha256=").strip()
    expected = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(provided, expected):
        _record_security_event()
        raise ValueError("invalid webhook signature")


def _max_age_seconds() -> int:
    try:
        return max(0, int(os.getenv("PESAGUARD_WEBHOOK_MAX_AGE_SECONDS", "300")))
    except ValueError:
        return 300


def _validate_timestamp(payload: Mapping[str, Any], *, now: datetime | None = None) -> None:
    """Replay protection: reject callbacks older than the configured window.

    Africa's Talking callbacks that omit a timestamp are accepted (the HMAC
    still authenticates them); callbacks that carry one are enforced strictly.
    """
    raw = payload.get("timestamp") or payload.get("receivedAt") or payload.get("sentAt")
    if not raw:
        return
    now = now or datetime.now(timezone.utc)
    value = str(raw).strip()
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("webhook timestamp is invalid") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    skew_seconds = 60
    if parsed > now + timedelta_seconds(skew_seconds):
        raise ValueError("webhook timestamp is in the future")
    age = (now - parsed).total_seconds()
    max_age = _max_age_seconds()
    if max_age and age > max_age:
        raise ValueError("webhook timestamp is too old (possible replay)")


def timedelta_seconds(seconds: int):
    from datetime import timedelta

    return timedelta(seconds=seconds)


def _payload_hash(raw_body: bytes) -> str:
    return hashlib.sha256(raw_body).hexdigest()


def _parse_payload(raw_body: bytes) -> dict[str, Any]:
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("webhook payload must be valid JSON") from exc
    if not isinstance(payload, dict):
        raise ValueError("webhook payload must be an object")
    return payload


def process_delivery_webhook(
    session: Session,
    raw_body: bytes,
    *,
    signature: str | None,
    secret: str,
    provider: str = "africas_talking",
) -> dict[str, Any]:
    """Authenticated, idempotent, inbox-persisted delivery callback pipeline.

    Pipeline: signature -> schema -> replay protection -> idempotency ->
    persist inbox event -> apply status -> persist delivery report.
    Callbacks referencing unknown notifications are stored as `unprocessed`
    for administrative replay instead of failing the provider's retry loop.
    """
    verify_signature(raw_body, signature, secret)
    payload = _parse_payload(raw_body)
    _validate_timestamp(payload)

    provider_event_id = _required_string(payload, "id", "messageId", "messageID")
    event_type = _required_string(payload, "eventType", default="sms.delivery")
    existing = session.query(CommunicationWebhookEvent).filter_by(
        provider=provider,
        provider_event_id=provider_event_id,
        event_type=event_type,
    ).one_or_none()
    if existing is not None:
        return {"status": "duplicate", "event_id": existing.id}

    provider_message_id = _first_string(payload, "messageId", "messageID", "id")
    notification = session.query(CommunicationNotification).filter_by(
        provider=provider,
        provider_message_id=provider_message_id,
    ).one_or_none()

    now = datetime.now(timezone.utc)
    event = CommunicationWebhookEvent(
        id=f"communication_webhook_{uuid.uuid4().hex}",
        tenant_id=notification.tenant_id if notification is not None else None,
        provider=provider,
        provider_event_id=provider_event_id,
        event_type=event_type,
        payload=payload,
        payload_hash=_payload_hash(raw_body),
        status="received",
        processing_status="pending",
        signature_valid=1,
        attempt_count=1,
        received_at=now,
    )
    session.add(event)

    if notification is None:
        # Inbox pattern: persist for investigation/replay; respond OK so the
        # provider does not storm retries for a message we do not recognize.
        event.processing_status = "unprocessed"
        event.status = "unmatched"
        event.last_error = "delivery callback does not reference a known notification"
        session.flush()
        return {"status": "pending_review", "event_id": event.id}

    try:
        result = _apply_delivery_payload(session, notification, payload, provider, provider_event_id, now)
    except Exception as exc:
        event.processing_status = "unprocessed"
        event.last_error = "delivery_event_processing_failed"
        session.flush()
        raise
    event.processing_status = "processed"
    event.status = "processed"
    event.processed_at = datetime.now(timezone.utc)
    session.flush()
    _publish_status_event(notification, provider, provider_event_id)
    return {"status": "processed", "event_id": event.id, "notification_id": notification.id, **result}


def replay_webhook_event(session: Session, event_id: str, *, provider: str = "africas_talking") -> dict[str, Any]:
    """Administratively reprocess a stored webhook event (audited by callers)."""
    event = session.query(CommunicationWebhookEvent).filter_by(id=event_id).one_or_none()
    if event is None:
        raise ValueError("webhook event not found")
    if event.processing_status == "processed":
        return {"status": "already_processed", "event_id": event.id}
    if event.provider == "reawap":
        # The live signed handler owns Reawap scope and normalized receipt state.
        # Do not reinterpret its minimal event projection as an SMS payload.
        raise ValueError("Reawap receipts are reconciled by the communications worker")
    stored_payload = event.payload or {}
    if event.provider == "resend":
        if event.signature_valid != 1 or event.processing_status == "ignored":
            raise ValueError("Resend event is not eligible for replay")
        return process_resend_delivery_event(
            session,
            provider_event_id=event.provider_event_id,
            event_type=event.event_type,
            payload=event.payload,
            raw_body=b"",
        )
    stored_message_id = _first_string(stored_payload, "messageId", "messageID", "id")
    notification = session.query(CommunicationNotification).filter_by(
        provider=event.provider,
        provider_message_id=stored_message_id,
    ).one_or_none()
    event.attempt_count = (event.attempt_count or 0) + 1
    if notification is None:
        event.last_error = "replay failed: delivery callback does not reference a known notification"
        session.flush()
        return {"status": "unresolved", "event_id": event.id}
    now = datetime.now(timezone.utc)
    result = _apply_delivery_payload(session, notification, event.payload or {}, event.provider, event.provider_event_id, now)
    event.processing_status = "processed"
    event.status = "processed"
    event.processed_at = now
    event.last_error = None
    session.flush()
    _publish_status_event(notification, event.provider, event.provider_event_id)
    return {"status": "processed", "event_id": event.id, "notification_id": notification.id, **result}


def ignore_webhook_event(session: Session, event_id: str) -> dict[str, Any]:
    """Mark an inbox event as ignored so it no longer appears as actionable."""
    event = session.query(CommunicationWebhookEvent).filter_by(id=event_id).one_or_none()
    if event is None:
        raise ValueError("webhook event not found")
    event.processing_status = "ignored"
    event.processed_at = datetime.now(timezone.utc)
    session.flush()
    return {"status": "ignored", "event_id": event.id}


def _first_string(payload: Mapping[str, Any], *keys: str) -> str | None:
    for key in keys:
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _required_string(payload: Mapping[str, Any], *keys: str, default: str | None = None) -> str:
    value = _first_string(payload, *keys)
    if value:
        return value
    if default is not None:
        return default
    raise ValueError(f"webhook field {keys[0]!r} is required")


def _map_delivery_status(value: Any) -> NotificationStatus:
    normalized = str(value or "").strip().casefold()
    if normalized in {"delivered", "delivery", "success"}:
        return NotificationStatus.DELIVERED
    if normalized in {"opened", "open"}:
        return NotificationStatus.OPENED
    if normalized in {"clicked", "click"}:
        return NotificationStatus.CLICKED
    if normalized in {"bounced", "bounce", "hard_bounce", "soft_bounce"}:
        return NotificationStatus.BOUNCED
    if normalized in {"complained", "complaint", "spam"}:
        return NotificationStatus.COMPLAINED
    if normalized in {"sent", "submitted"}:
        return NotificationStatus.SUBMITTED
    if normalized in {"expired", "failed", "rejected", "undelivered"}:
        return NotificationStatus.FAILED
    raise ValueError("unsupported delivery status")


def _apply_delivery_payload(
    session: Session,
    notification: CommunicationNotification,
    payload: Mapping[str, Any],
    provider: str,
    provider_event_id: str,
    now: datetime,
) -> dict[str, Any]:
    """Apply one delivery report to a notification (idempotent at DB level)."""
    status = _map_delivery_status(payload.get("status"))
    report = CommunicationDeliveryReport(
        id=f"delivery_{uuid.uuid4().hex}",
        notification_id=notification.id,
        tenant_id=notification.tenant_id,
        provider=provider,
        provider_event_id=provider_event_id,
        status=status.value,
        raw_payload=dict(payload),
        received_at=now,
        delivered_at=now if status == NotificationStatus.DELIVERED else None,
    )
    session.add(report)
    notification.status = transition(notification.status, status)
    notification.updated_at = now
    if status == NotificationStatus.SUBMITTED and notification.submitted_at is None:
        notification.submitted_at = now
    elif status == NotificationStatus.DELIVERED:
        if notification.delivered_at is None:
            notification.delivered_at = now
        if notification.submitted_at is None:
            notification.submitted_at = now
    elif status == NotificationStatus.FAILED and notification.failed_at is None:
        notification.failed_at = now
    return {"delivery_status": status.value}


def _publish_status_event(notification: CommunicationNotification, provider: str, provider_event_id: str) -> None:
    """Best-effort lifecycle event emission; never breaks webhook processing."""
    try:
        from .events import build_status_event, publish_status_event

        publish_status_event(build_status_event(
            notification.status,
            notification_id=notification.id,
            tenant_id=notification.tenant_id,
            provider=provider,
            provider_message_id=provider_event_id,
            correlation_id=notification.correlation_id,
            trace_id=notification.trace_id,
        ))
    except Exception:
        pass



_RESEND_EVENT_STATUSES = {
    "email.sent": NotificationStatus.SENT,
    "email.delivered": NotificationStatus.DELIVERED,
    "email.delivery_delayed": NotificationStatus.SUBMITTED,
    "email.opened": NotificationStatus.OPENED,
    "email.clicked": NotificationStatus.CLICKED,
    "email.bounced": NotificationStatus.BOUNCED,
    "email.complained": NotificationStatus.COMPLAINED,
    "email.failed": NotificationStatus.FAILED,
    "email.suppressed": NotificationStatus.REJECTED,
}


def process_resend_delivery_event(
    session: Session,
    *,
    provider_event_id: str,
    event_type: str,
    payload: Mapping[str, Any],
    raw_body: bytes,
    retain_unmatched: bool = True,
) -> dict[str, Any]:
    """Persist one verified Resend webhook and update its outbox notification.

    The caller must verify the Svix signature against raw_body before invoking
    this function. On a shared endpoint, retain only known sender candidates
    until an exact local provider message ID becomes available.
    """
    if not provider_event_id or len(provider_event_id) > 255:
        raise ValueError("Resend webhook event ID is invalid")
    if event_type not in _RESEND_EVENT_STATUSES:
        return {"status": "ignored"}
    data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
    provider_message_id = _first_string(data, "email_id", "id")
    if not provider_message_id:
        raise ValueError("Resend webhook is missing data.email_id")

    existing = session.query(CommunicationWebhookEvent).filter_by(
        provider="resend", provider_event_id=provider_event_id, event_type=event_type
    ).with_for_update().one_or_none()
    if existing is not None:
        stored_data = (existing.payload or {}).get("data") or {}
        if _first_string(stored_data, "email_id", "id") != provider_message_id:
            raise ValueError("Resend event identity mismatch")
        if existing.processing_status == "ignored":
            return {"status": "ignored"}
        if existing.processing_status == "processed":
            report = session.query(CommunicationDeliveryReport).filter_by(
                provider="resend", provider_event_id=provider_event_id, tenant_id=existing.tenant_id
            ).one_or_none()
            if report is None or report.status != _RESEND_EVENT_STATUSES[event_type].value:
                raise ValueError("Processed Resend event has no matching delivery report")
            return {"status": "duplicate", "event_id": existing.id}

    notification = session.query(CommunicationNotification).filter_by(
        provider="resend", provider_message_id=provider_message_id
    ).with_for_update().one_or_none()
    auth_email = None
    if notification is not None:
        audit_id = str((notification.metadata_json or {}).get("email_notification_id") or "")
        if audit_id:
            auth_email = session.query(EmailNotification).filter_by(
                id=audit_id,
                tenant_id=notification.tenant_id,
            ).one_or_none()
    else:
        auth_email = session.query(EmailNotification).filter_by(
            provider="resend",
            provider_message_id=provider_message_id,
        ).with_for_update().one_or_none()
    owner = notification if notification is not None else auth_email
    if existing is not None and existing.tenant_id is not None:
        if owner is None or owner.tenant_id != existing.tenant_id:
            raise ValueError("Resend event tenant mismatch")
    if owner is None and not retain_unmatched:
        return {"status": "ignored"}
    now = datetime.now(timezone.utc)
    event_payload = dict(payload)
    if owner is None:
        # Keep enough to reconcile a webhook that raced the sender's commit.
        # Never store recipients, subjects, URLs or arbitrary tags without a match.
        event_payload = {"type": event_type, "data": {"email_id": provider_message_id}}
        if isinstance(payload.get("created_at"), str):
            event_payload["created_at"] = payload["created_at"][:64]
    if existing is None:
        event = CommunicationWebhookEvent(
            id=f"communication_webhook_{uuid.uuid4().hex}",
            tenant_id=owner.tenant_id if owner is not None else None,
            provider="resend",
            provider_event_id=provider_event_id,
            event_type=event_type,
            payload=event_payload,
            payload_hash=_payload_hash(raw_body),
            status="received",
            processing_status="pending",
            signature_valid=1,
            attempt_count=1,
            received_at=now,
        )
        session.add(event)
    else:
        event = existing
        event.attempt_count = (event.attempt_count or 0) + 1
        if owner is not None:
            event.tenant_id = owner.tenant_id
        event.status = "received"
        event.last_error = None
    if notification is None and auth_email is None:
        event.processing_status = "unprocessed"
        event.status = "unmatched"
        event.last_error = "Resend callback does not reference a known PesaGuard email notification"
        session.flush()
        return {"status": "pending_review", "event_id": event.id}

    status = _RESEND_EVENT_STATUSES[event_type]
    if notification is not None:
        current = NotificationStatus(notification.status)
    # Provider events can arrive out of order. Never regress a delivered/opened
    # message because a delayed "sent" event arrived afterwards. A bounce or
    # complaint is authoritative and may supersede a prior delivery/open event.
    terminal = {NotificationStatus.BOUNCED, NotificationStatus.COMPLAINED,
                NotificationStatus.FAILED, NotificationStatus.REJECTED}
    if notification is not None:
        if current not in terminal:
            if status in terminal:
                notification.status = status.value
            elif (
                current is NotificationStatus.DEAD_LETTER
                and notification.provider_outcome == "outcome_unknown"
            ):
                notification.status = status.value
            else:
                try:
                    notification.status = transition(current, status)
                except ValueError:
                    pass
        if status == NotificationStatus.DELIVERED and notification.delivered_at is None:
            notification.delivered_at = now
            if notification.submitted_at is None:
                notification.submitted_at = now
        if status in {NotificationStatus.FAILED, NotificationStatus.BOUNCED, NotificationStatus.COMPLAINED,
                      NotificationStatus.REJECTED} and notification.failed_at is None:
            notification.failed_at = now
        outcome_status = NotificationStatus(notification.status)
        if outcome_status in {
            NotificationStatus.ACCEPTED,
            NotificationStatus.SUBMITTED,
            NotificationStatus.SENT,
            NotificationStatus.OPENED,
            NotificationStatus.CLICKED,
        }:
            notification.provider_outcome = "accepted"
        elif outcome_status is NotificationStatus.DELIVERED:
            notification.provider_outcome = "delivered"
        elif outcome_status is NotificationStatus.BOUNCED:
            notification.provider_outcome = "bounced"
        elif outcome_status is NotificationStatus.COMPLAINED:
            notification.provider_outcome = "complained"
        elif outcome_status in {
            NotificationStatus.FAILED,
            NotificationStatus.REJECTED,
        }:
            notification.provider_outcome = "failed"
        notification.provider_outcome_at = now
        notification.provider_reconciliation_due_at = None
        notification.updated_at = now
        from .models import CommunicationEmailDeliveryCapability

        capability = session.query(CommunicationEmailDeliveryCapability).filter_by(
            notification_id=notification.id,
            tenant_id=notification.tenant_id,
        ).one_or_none()
        if capability is not None:
            session.delete(capability)
    if auth_email is not None:
        current_delivery_status = auth_email.delivery_status
        terminal_delivery_statuses = {
            NotificationStatus.BOUNCED,
            NotificationStatus.COMPLAINED,
            NotificationStatus.FAILED,
            NotificationStatus.REJECTED,
        }
        delivery_order = {
            "unknown": -1,
            NotificationStatus.ACCEPTED.value: 0,
            NotificationStatus.SUBMITTED.value: 1,
            NotificationStatus.SENT.value: 2,
            NotificationStatus.DELIVERED.value: 3,
            NotificationStatus.OPENED.value: 4,
            NotificationStatus.CLICKED.value: 5,
        }
        if current_delivery_status not in {status.value for status in terminal_delivery_statuses}:
            if status in terminal_delivery_statuses or delivery_order.get(status.value, -1) >= delivery_order.get(current_delivery_status, -1):
                auth_email.delivery_status = status.value
        auth_email.delivery_updated_at = now
        if status == NotificationStatus.DELIVERED and auth_email.delivered_at is None:
            auth_email.delivered_at = now
        if status in terminal_delivery_statuses and auth_email.failed_at is None:
            auth_email.failed_at = now
    session.add(CommunicationDeliveryReport(
        id=f"delivery_{uuid.uuid4().hex}",
        notification_id=notification.id if notification is not None else None,
        tenant_id=notification.tenant_id if notification is not None else auth_email.tenant_id,
        provider="resend",
        provider_event_id=provider_event_id,
        status=status.value,
        raw_payload=event_payload,
        received_at=now,
        delivered_at=now if status == NotificationStatus.DELIVERED else None,
    ))
    event.processing_status = "processed"
    event.status = "processed"
    event.processed_at = now
    session.flush()
    if notification is not None:
        # A successful flush can still be rolled back by the public-status
        # write. Never publish a delivery for a failed or reused transaction.
        transaction = session.get_transaction()

        @sa_event.listens_for(session, "after_commit", once=True)
        def publish_committed_receipt(committed_session):
            if committed_session.get_transaction() is transaction and not committed_session.in_nested_transaction():
                _publish_status_event(notification, "resend", provider_message_id)

        try:
            from pesaguard.infrastructure.observability.metrics import (
                record_notification_reminder_metric,
            )
            if notification.template_id == "email.secure.verification_reminder":
                reminder_type = "verification"
            elif notification.template_id == "email.secure.invitation_expiring":
                reminder_type = "invitation"
            else:
                reminder_type = None
            if reminder_type is not None:
                outcome = (
                    "delivered" if status == NotificationStatus.DELIVERED
                    else "failed" if status in terminal
                    else "cancelled" if status == NotificationStatus.CANCELLED
                    else "expired" if status == NotificationStatus.EXPIRED
                    else None
                )
                if outcome:
                    record_notification_reminder_metric(reminder_type, outcome)
        except Exception:
            pass
        tracked_id = notification.id
        delivery_status = notification.status
    else:
        tracked_id = auth_email.id
        delivery_status = auth_email.delivery_status
    return {
        "status": "processed",
        "event_id": event.id,
        "notification_id": notification.id if notification is not None else None,
        "email_notification_id": auth_email.id if auth_email is not None else None,
        "tracked_id": tracked_id,
        "delivery_status": delivery_status,
    }
