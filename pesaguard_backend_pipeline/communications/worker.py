from __future__ import annotations

from environment import required_env

import base64
import json
import logging
import os
import socket
import uuid
import random
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Any, Callable

from sqlalchemy.orm import Session

import time
from .core.enums import CommunicationChannel, CommunicationPriority
from .core.error_categories import ProviderErrorCategory, category_for_exception, is_retryable
from .core.interfaces import NotificationRequest, ProviderMessage
from .core.state_machine import transition
from .core.exceptions import CommunicationError, PermanentCommunicationError
from .cost import build_cost
from .incidents import report_incident, sla_breach
from .models import CommunicationAttempt, CommunicationConversationMessage, CommunicationNotification, CommunicationSmsDevice
from .outbox import claim_entries, complete_entry, fail_entry


def _enqueue_policy_sms_event(session: Session, event: dict[str, Any], provider_factory: Callable[[], Any]) -> str | None:
    """Enqueue SMS only when the event policy explicitly selects SMS.

    This is the final guard against accidentally turning high-volume ingestion
    or successful transaction events into one message per ledger row.
    """
    from .application.notification_service import NotificationService
    from .policy import NotificationPolicyEngine

    tenant_id = str(event.get("tenant_id") or "").strip()
    event_name = str(event.get("event") or "").strip()
    if not tenant_id or not event_name:
        return False
    context = _notification_event_context(event)
    recipient = str(event.get("recipient_phone") or (event.get("recipient") if not (event.get("recipient_user_id") or event.get("user_id")) else "") or "").strip()
    if not recipient or "@" in recipient:
        return False
    # Ordinary successful transactions belong in the ledger/digest, not in
    # tenant SMS inboxes. Only tenant-threshold high-value successes bypass it.
    if event_name in {"transaction.completed", "transaction.received"}:
        from .notification_engine import TenantNotificationSettings
        from .policy import _amount, _tenant_defaults
        tenant_settings = session.query(TenantNotificationSettings).filter_by(tenant_id=tenant_id).one_or_none()
        amount = _amount(context)
        configured_currency = str(tenant_settings.currency if tenant_settings else "KES").upper()
        event_currency = str(context.get("currency") or configured_currency).upper()
        threshold = Decimal(str(tenant_settings.high_value_threshold if tenant_settings else _tenant_defaults(None)["high_value_threshold"]))
        if amount is None or event_currency != configured_currency or (amount < threshold and not (tenant_settings and tenant_settings.digest_frequency == "realtime")):
            return False
    # Never trust tenant policy overrides embedded in a Kafka event payload.
    # The default server-side policy is fail-closed for routine transactions.
    from .notification_engine import TenantNotificationSettings
    tenant_settings = session.query(TenantNotificationSettings).filter_by(tenant_id=tenant_id).one_or_none()
    policy_config = {
        "high_value_threshold": str(tenant_settings.high_value_threshold),
        "digest_frequency": tenant_settings.digest_frequency,
        "quiet_hours_start": tenant_settings.quiet_hours_start,
        "quiet_hours_end": tenant_settings.quiet_hours_end,
        "quiet_hours_timezone": tenant_settings.timezone,
    } if tenant_settings else None
    decision = NotificationPolicyEngine().decide(
        event_name, tenant_id=tenant_id, tenant_config=policy_config, context=context,
    )
    if CommunicationChannel.SMS not in decision.channels:
        return False
    if tenant_settings is not None and decision.priority != CommunicationPriority.CRITICAL and (not tenant_settings.enabled or not tenant_settings.channels_enabled.get("sms", True)):
        return False

    event_id = str(event.get("event_id") or event.get("id") or "").strip()
    if not event_id:
        return False
    message = context.get("message")
    if not isinstance(message, str) or not message.strip():
        message = str(decision.template or event_name)
    notification = NotificationService(session, provider_factory()).enqueue(NotificationRequest(
        tenant_id=tenant_id,
        recipient=recipient,
        message=message[:1600],
        channel=CommunicationChannel.SMS,
        priority=decision.priority,
        template_id=decision.template,
        idempotency_key=event_id,
        variables={
            "purpose": "transactional",
            "event": event_name,
            "policy_reasons": list(decision.reasons),
            "policy_fallback_channels": [channel.value for channel in decision.fallback_channels],
            "fallback_email_recipient": str(event.get("recipient_email") or context.get("recipient_email") or "").strip().lower(),
            "fallback_email_subject": str(context.get("email_subject") or context.get("subject") or context.get("title") or "PesaGuard transaction alert")[:200],
            "fallback_email_message": str(context.get("email_message") or context.get("message") or context.get("summary") or message)[:12000],
        },
        correlation_id=event.get("correlation_id"),
        trace_id=event.get("trace_id"),
    ))
    return notification.id


def _enqueue_policy_email_event(session: Session, event: dict[str, Any]) -> str | None:
    """Queue targeted policy-approved email using the shared durable outbox."""
    from .application.notification_service import NotificationService

    tenant_id = str(event.get("tenant_id") or "").strip()
    event_name = str(event.get("event") or "").strip()
    context = _notification_event_context(event)
    generic_recipient = str(event.get("recipient") or "").strip()
    recipient = str(event.get("recipient_email") or context.get("recipient_email") or (generic_recipient if "@" in generic_recipient else "")).strip().lower()
    if not tenant_id or not event_name or not recipient:
        return False
    from .policy import NotificationPolicyEngine
    from .notification_engine import TenantNotificationSettings
    tenant_settings = session.query(TenantNotificationSettings).filter_by(tenant_id=tenant_id).one_or_none()
    policy_config = {
        "high_value_threshold": str(tenant_settings.high_value_threshold),
        "digest_frequency": tenant_settings.digest_frequency,
        "quiet_hours_start": tenant_settings.quiet_hours_start,
        "quiet_hours_end": tenant_settings.quiet_hours_end,
        "quiet_hours_timezone": tenant_settings.timezone,
    } if tenant_settings else None
    if event_name in {"transaction.completed", "transaction.received"}:
        from .policy import _amount, _tenant_defaults
        amount = _amount(context)
        configured_currency = str(tenant_settings.currency if tenant_settings else "KES").upper()
        event_currency = str(context.get("currency") or configured_currency).upper()
        threshold = Decimal(str(tenant_settings.high_value_threshold if tenant_settings else _tenant_defaults(None)["high_value_threshold"]))
        if amount is None or event_currency != configured_currency or amount < threshold:
            return False
    decision = NotificationPolicyEngine().decide(event_name, tenant_id=tenant_id, tenant_config=policy_config, context=context)
    if CommunicationChannel.EMAIL not in decision.channels:
        return False
    if tenant_settings is not None and decision.priority != CommunicationPriority.CRITICAL and (not tenant_settings.enabled or not tenant_settings.channels_enabled.get("email", True)):
        return False
    event_id = str(event.get("event_id") or event.get("id") or "").strip()
    if not event_id:
        return False
    message = context.get("email_message") or context.get("message") or context.get("summary")
    if not isinstance(message, str) or not message.strip():
        message = str(decision.template or event_name).replace(".", " ").capitalize()
    subject = context.get("email_subject") or context.get("subject") or context.get("title")
    if not isinstance(subject, str) or not subject.strip():
        subject = "PesaGuard account notification"
    provider = build_resend_email_provider()
    notification = NotificationService(session, provider).enqueue(NotificationRequest(
        tenant_id=tenant_id,
        recipient=recipient,
        message=message[:12000],
        channel=CommunicationChannel.EMAIL,
        priority=decision.priority,
        template_id=decision.template,
        idempotency_key=f"{event_id}:email:{recipient}"[:255],
        variables={
            "purpose": "transactional",
            "subject": subject[:200],
            "title": subject[:200],
            "event": event_name,
            "policy_reasons": list(decision.reasons),
            "tags": [{"name": "product", "value": "pesaguard"}, {"name": "event", "value": event_name[:64]}],
        },
        correlation_id=event.get("correlation_id"),
        trace_id=event.get("trace_id"),
    ))
    return notification.id
from .providers.factory import build_sms_provider, build_africas_talking_provider, build_textbee_provider, build_resend_email_provider

logger = logging.getLogger(__name__)

_PROVIDER_FAILURE_THRESHOLD = max(1, int(os.getenv("PESAGUARD_COMMUNICATION_PROVIDER_INCIDENT_THRESHOLD", "10")))
_MAX_ATTEMPTS_DEFAULT = 5




def _enqueue_policy_webhook_event(session: Session, event: dict[str, Any], event_id: str) -> str | None:
    """Queue an outbound webhook fan-out through the communications outbox."""
    tenant_id = str(event.get("tenant_id") or "").strip()
    event_name = str(event.get("event") or "").strip()
    if not tenant_id or not event_name or not event_id:
        return None
    from models import WebhookConfig
    from .notification_engine import TenantNotificationSettings
    from .models import CommunicationNotification
    from .outbox import enqueue_notification

    settings = session.query(TenantNotificationSettings).filter_by(tenant_id=tenant_id).one_or_none()
    priority = CommunicationPriority.CRITICAL if event_name.startswith(("fraud.", "security.")) else CommunicationPriority.HIGH if event_name in {"transaction.failed", "transaction.mismatch", "reconciliation.exception_created"} else CommunicationPriority.NORMAL
    if settings is None:
        return None
    if priority != CommunicationPriority.CRITICAL and (not settings.enabled or not settings.channels_enabled.get("webhook", False)):
        return None
    subscribers = session.query(WebhookConfig).filter_by(tenant_id=tenant_id, active=True).all()
    if not any(event_name in (subscription.event_types or []) for subscription in subscribers):
        return None
    idempotency_key = f"{event_id}:webhook"[:255]
    existing = session.query(CommunicationNotification).filter_by(tenant_id=tenant_id, idempotency_key=idempotency_key).one_or_none()
    if existing is not None:
        return existing.id
    context = event.get("context") if isinstance(event.get("context"), dict) else {}
    safe_context = {
        key: context[key] for key in ("title", "summary", "amount", "currency", "status", "transaction_id", "resource_id")
        if key in context and isinstance(context[key], (str, int, float, bool, type(None)))
    }
    payload = {
        "id": event_id, "tenant_id": tenant_id, "event": event_name,
        "occurred_at": str(event.get("occurred_at") or datetime.now(timezone.utc).isoformat()),
        "data": safe_context,
    }
    now = datetime.now(timezone.utc)
    notification = CommunicationNotification(
        id=f"comm_{uuid.uuid4().hex}", tenant_id=tenant_id, channel=CommunicationChannel.WEBHOOK.value,
        recipient="tenant", message=json.dumps(payload, separators=(",", ":"), default=str),
        priority=priority.value, status="queued", idempotency_key=idempotency_key, provider="pesaguard_webhook",
        correlation_id=event.get("correlation_id"), trace_id=event.get("trace_id"),
        metadata_json={"purpose": "transactional", "event": event_name, "event_id": event_id, "payload": payload},
        queued_at=now, created_at=now, updated_at=now,
    )
    session.add(notification)
    session.flush()
    enqueue_notification(session, notification)
    return notification.id


def _enqueue_dashboard_in_app_event(session: Session, event: dict[str, Any], event_id: str, *, delivery_refs: dict[str, dict[str, Any]] | None = None) -> bool:
    """Mirror policy-approved operational events into the authenticated user's inbox."""
    tenant_id = str(event.get("tenant_id") or "").strip()
    event_name = str(event.get("event") or "").strip()
    context = _notification_event_context(event)
    if not tenant_id or not event_name:
        return False
    from .policy import NotificationPolicyEngine
    from .notification_engine import TenantNotificationSettings
    tenant_settings = session.query(TenantNotificationSettings).filter_by(tenant_id=tenant_id).one_or_none()
    policy_config = {
        "high_value_threshold": str(tenant_settings.high_value_threshold),
        "quiet_hours_start": tenant_settings.quiet_hours_start,
        "quiet_hours_end": tenant_settings.quiet_hours_end,
        "quiet_hours_timezone": tenant_settings.timezone,
    } if tenant_settings else None
    decision = NotificationPolicyEngine().decide(event_name, tenant_id=tenant_id, tenant_config=policy_config, context=context)
    if not decision.channels:
        return False
    if tenant_settings is not None and (not tenant_settings.enabled or not tenant_settings.channels_enabled.get("in_app", True)) and decision.priority != CommunicationPriority.CRITICAL:
        return False
    # Routine successful payments stay in the ledger and digest stream; only
    # high-value successes become individual tenant inbox alerts.
    if event_name in {"transaction.completed", "transaction.received"}:
        from .policy import _tenant_defaults, _amount
        from .notification_engine import TenantNotificationSettings
        amount = _amount(context)
        tenant_settings = session.query(TenantNotificationSettings).filter_by(tenant_id=tenant_id).one_or_none()
        configured_currency = str(tenant_settings.currency if tenant_settings else "KES").upper()
        event_currency = str(context.get("currency") or configured_currency).upper()
        threshold = Decimal(str(tenant_settings.high_value_threshold if tenant_settings else _tenant_defaults(None)["high_value_threshold"]))
        if amount is None or event_currency != configured_currency or amount < threshold:
            return False

    from models import UserIdentity
    identity = None
    user_id = str(
        event.get("recipient_user_id") or event.get("user_id")
        or (event.get("recipient") if event.get("delivery_channel") in {"push", "multi", "all"} else "")
        or ""
    ).strip()
    if user_id:
        identity = session.query(UserIdentity).filter_by(
            tenant_id=tenant_id, user_id=user_id, status="ACTIVE",
        ).one_or_none()
    else:
        email = str(event.get("recipient_email") or context.get("recipient_email") or "").strip().lower()
        generic_recipient = str(event.get("recipient") or "").strip()
        if not email and "@" in generic_recipient:
            email = generic_recipient.lower()
        phone = str(event.get("recipient_phone") or context.get("recipient_phone") or "").strip()
        if not phone and generic_recipient and "@" not in generic_recipient:
            phone = generic_recipient
        if email:
            identity = session.query(UserIdentity).filter_by(
                tenant_id=tenant_id, email=email, email_verified=True, status="ACTIVE",
            ).one_or_none()
        if identity is None and phone:
            identity = session.query(UserIdentity).filter_by(
                tenant_id=tenant_id, phone=phone, phone_verified=True, status="ACTIVE",
            ).one_or_none()
    if identity is None:
        return False

    from dashboard_search_notifications import UserNotification, create_user_notification
    stable_id = "ntf_" + uuid.uuid5(uuid.NAMESPACE_URL, f"{tenant_id}:{identity.user_id}:{event_id}").hex
    existing = session.query(UserNotification).filter_by(
        id=stable_id, tenant_id=tenant_id, user_id=identity.user_id,
    ).one_or_none()
    if existing is not None:
        return False
    title = str(context.get("title") or event.get("title") or "PesaGuard alert").strip()[:200]
    body = str(context.get("summary") or context.get("message") or event.get("message") or title).strip()[:4000]
    if not body:
        body = title
    route = (
        "/transactions" if event_name.startswith("transaction.") else
        "/reconciliation" if event_name.startswith("reconciliation.") or event_name == "transaction.mismatch" else
        "/investigations" if event_name.startswith("fraud.") else
        "/security" if event_name.startswith("security.") else
        "/integrations" if event_name.startswith("provider.") else
        "/reports" if event_name.startswith("report.") else
        "/notifications"
    )
    resource_id = str(event.get("resource_id") or event.get("transaction_id") or context.get("resource_id") or "").strip()
    action_url = f"{route}?record={resource_id}" if resource_id else route
    category = next((name for name in ("fraud", "security", "reconciliation", "transaction", "provider", "report") if event_name.startswith(name + ".")), "system")
    create_user_notification(
        session, tenant_id=tenant_id, user_id=identity.user_id, title=title, body=body,
        category=category, resource_type=category, resource_id=resource_id or None,
        action_url=action_url, metadata={
            "event": event_name,
            "source_event_id": event_id,
            "deliveries": {
                "in_app": {"status": "unread"},
                "email": (delivery_refs or {}).get("email", {"status": "not_eligible"}),
                "sms": (delivery_refs or {}).get("sms", {"status": "not_eligible"}),
                "webhook": (delivery_refs or {}).get("webhook", {"status": "not_eligible"}),
            },
        },
        notification_id=stable_id,
    )
    return True

def _notification_event_context(event: dict[str, Any]) -> dict[str, Any]:
    """Normalize event envelope fields without trusting event-supplied policy settings."""
    context = dict(event.get("context")) if isinstance(event.get("context"), dict) else {}
    for key in (
        "amount", "currency", "status", "transaction_id", "resource_id",
        "risk_score", "title", "summary", "message", "recipient_email", "recipient_phone",
    ):
        if key not in context and event.get(key) is not None:
            context[key] = event[key]
    return context


def _event_occurred_at(event: dict[str, Any], context: dict[str, Any]) -> datetime:
    """Use source event time when valid; fall back to ingestion time."""
    value = event.get("occurred_at") or event.get("created_at") or context.get("timestamp")
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return datetime.now(timezone.utc)


def _tenant_quota_decision(session: Session, notification: CommunicationNotification):
    """Apply a shared Redis quota before contacting an external provider."""
    if notification.channel not in {"email", "sms", "webhook"}:
        return {"allowed": True, "reason": "not_rate_limited"}
    from .notification_engine import RedisTenantRateLimiter, TenantNotificationSettings
    settings = session.query(TenantNotificationSettings).filter_by(tenant_id=notification.tenant_id).one_or_none()
    default_limit = {"email": 12, "sms": 30, "webhook": 120}[notification.channel]
    limit = int(getattr(settings, f"{notification.channel}_hourly_limit", default_limit))
    try:
        import redis
        redis_url = os.getenv("REDIS_URL")
        if not redis_url:
            raise RuntimeError("REDIS_URL is not configured")
        client = redis.Redis.from_url(redis_url, decode_responses=False, socket_connect_timeout=2, socket_timeout=2)
        return RedisTenantRateLimiter(client).acquire(
            tenant_id=notification.tenant_id, channel=notification.channel, limit=limit,
            priority=notification.priority,
        )
    except Exception:
        if notification.priority == "critical":
            return {"allowed": True, "reason": "redis_unavailable_critical_override"}
        return {"allowed": False, "reason": "rate_limiter_unavailable_fail_closed", "retry_after_seconds": 60}


def process_outbox_once(
    session: Session,
    *,
    provider_factory: Callable[[], Any] | None = None,
    worker_id: str | None = None,
    limit: int = 50,
    publish_events: bool = True,
) -> int:
    use_configured_provider_factory = provider_factory is None
    provider_factory = provider_factory or build_sms_provider
    worker_id = worker_id or f"{socket.gethostname()}-{uuid.uuid4().hex[:8]}"
    entries = claim_entries(session, worker_id=worker_id, limit=limit, lease_seconds=240)
    provider_failures: dict[str, int] = {}
    for entry in entries:
        notification = session.query(CommunicationNotification).filter_by(id=entry.notification_id).one()
        quota = _tenant_quota_decision(session, notification)
        if not quota.get("allowed"):
            # Quota deferrals are not provider failures and must not consume retry budget.
            entry.status = "retrying"
            entry.available_at = datetime.now(timezone.utc) + timedelta(seconds=max(1, int(quota.get("retry_after_seconds", 60))))
            entry.attempt_count = max(0, entry.attempt_count - 1)
            entry.leased_by = None
            entry.lease_expires_at = None
            session.commit()
            continue
        notification.status = transition(notification.status, "processing")
        _report_sla_breach_if_needed(session, notification)
        started_at = datetime.now(timezone.utc)
        attempt = CommunicationAttempt(
            id=f"attempt_{uuid.uuid4().hex}",
            notification_id=notification.id,
            attempt_number=entry.attempt_count,
            provider=notification.provider or "unknown",
            status="processing",
            started_at=started_at,
            cost=build_cost(CommunicationChannel(notification.channel), notification.message),
        )
        session.add(attempt)
        try:
            channel = CommunicationChannel(notification.channel)
            if channel is CommunicationChannel.WEBHOOK:
                provider = None
            elif channel is CommunicationChannel.PUSH:
                from .providers.factory import build_default_provider_for_channel
                provider = build_default_provider_for_channel(channel)
            elif use_configured_provider_factory and channel is CommunicationChannel.EMAIL:
                from .providers.factory import build_default_provider_for_channel
                provider = build_default_provider_for_channel(channel)
            elif use_configured_provider_factory and notification.provider == "textbee":
                provider = build_textbee_provider()
            elif use_configured_provider_factory and notification.provider == "africas_talking":
                # Preserve the provider selected when the notification was queued,
                # even if the deployment's default provider changes later.
                provider = build_africas_talking_provider()
            else:
                provider = provider_factory()
            variables = dict(notification.metadata_json or {})
            if notification.provider == "textbee":
                device_query = session.query(CommunicationSmsDevice).filter_by(
                    tenant_id=notification.tenant_id, provider="textbee", enabled=1
                )
                requested_device_id = variables.get("deviceId")
                if requested_device_id:
                    devices = device_query.filter_by(
                        provider_device_id=str(requested_device_id)
                    ).limit(2).all()
                else:
                    devices = device_query.filter_by(is_default=1).limit(2).all()
                    if not devices:
                        devices = device_query.limit(2).all()
                if len(devices) != 1:
                    raise PermanentCommunicationError(
                        "A tenant-owned default Textbee device must be configured, or a mapped device selected",
                        code="TEXTBEE_DEVICE_NOT_CONFIGURED",
                    )
                variables["deviceId"] = devices[0].provider_device_id
                variables.pop("simSubscriptionId", None)
                if devices[0].sim_subscription_id is not None:
                    variables["simSubscriptionId"] = devices[0].sim_subscription_id
            request = NotificationRequest(
                tenant_id=notification.tenant_id,
                recipient=notification.recipient,
                message=notification.message,
                channel=CommunicationChannel(notification.channel),
                priority=CommunicationPriority(notification.priority),
                idempotency_key=notification.idempotency_key,
                notification_id=notification.id,
                template_id=notification.template_id,
                variables=variables,
                correlation_id=notification.correlation_id,
                trace_id=notification.trace_id,
            )
            if channel is CommunicationChannel.WEBHOOK:
                from webhook_manager import WebhookManager
                webhook_result = WebhookManager(session).trigger_event(
                    notification.tenant_id, str(variables.get("event") or ""), dict(variables.get("payload") or {}),
                )
                if not webhook_result.get("webhooks_triggered"):
                    raise PermanentCommunicationError("No active tenant webhook subscribes to this event", code="WEBHOOK_SUBSCRIBER_NOT_FOUND")
                delivery_results = webhook_result.get("deliveries") or []
                all_failed = bool(delivery_results) and all(item.get("status") != "success" for item in delivery_results)
                result = ProviderMessage(
                    "pesaguard_webhook", f"webhook-event:{variables.get('event_id') or notification.id}",
                    "failed" if all_failed else "accepted", webhook_result,
                )
                if all_failed:
                    notification.failure_reason = "all_webhook_subscribers_failed"
            else:
                result = provider.send(request)
            digest_id = variables.get("digest_id")
            if digest_id and result.status in {"accepted", "submitted", "sent", "delivered"}:
                from .notification_engine import NotificationDigest
                digest = session.query(NotificationDigest).filter_by(
                    id=str(digest_id), tenant_id=notification.tenant_id, notification_id=notification.id,
                ).one_or_none()
                if digest is not None:
                    digest.status = "sent"
                    digest.sent_at = datetime.now(timezone.utc)
                    digest.failure_reason = None
            latency_ms = int((datetime.now(timezone.utc) - started_at).total_seconds() * 1000)
            notification.provider = result.provider
            notification.provider_message_id = result.provider_message_id
            notification.status = transition(notification.status, result.status)
            if result.provider == "textbee":
                conversation_message = session.query(CommunicationConversationMessage).filter_by(
                    provider="textbee",
                    provider_message_id=f"notification:{notification.id}",
                ).one_or_none()
                if conversation_message is not None:
                    conversation_message.status = result.status
            if notification.submitted_at is None and notification.status in {"accepted", "submitted", "sent"}:
                notification.submitted_at = datetime.now(timezone.utc)
            attempt.status = result.status
            attempt.provider = result.provider
            attempt.provider_message_id = result.provider_message_id
            attempt.latency_ms = latency_ms
            attempt.completed_at = datetime.now(timezone.utc)
            complete_entry(session, entry, worker_id=worker_id)
            if publish_events:
                _publish_transition(notification, result.provider, result.provider_message_id)
        except CommunicationError as exc:
            _handle_send_failure(session, notification=notification, entry=entry, attempt=attempt, exc=exc,
                                 worker_id=worker_id, started_at=started_at, publish_events=publish_events,
                                 provider_failures=provider_failures)
        except Exception as exc:
            wrapped = CommunicationError(str(exc), code="PROVIDER_UNAVAILABLE", retryable=True)
            _handle_send_failure(session, notification=notification, entry=entry, attempt=attempt, exc=wrapped,
                                 worker_id=worker_id, started_at=started_at, publish_events=publish_events,
                                 provider_failures=provider_failures)
        session.commit()
    return len(entries)


def _handle_send_failure(
    session: Session,
    *,
    notification: CommunicationNotification,
    entry,
    attempt: CommunicationAttempt,
    exc: CommunicationError,
    worker_id: str,
    started_at: datetime,
    publish_events: bool,
    provider_failures: dict[str, int],
) -> None:
    category = category_for_exception(exc)
    latency_ms = int((datetime.now(timezone.utc) - started_at).total_seconds() * 1000)
    max_attempts = entry.max_attempts or _MAX_ATTEMPTS_DEFAULT
    attempt_limit = min(max_attempts, 2) if exc.code == "PROVIDER_RATE_LIMITED" else max_attempts
    will_retry = bool(exc.retryable and is_retryable(category) and entry.attempt_count < attempt_limit)
    attempt.status = "retrying" if will_retry else "dead_letter"
    attempt.error_code = exc.code
    attempt.error_category = category.value
    attempt.error_detail = str(exc)
    attempt.latency_ms = latency_ms
    attempt.completed_at = datetime.now(timezone.utc)
    provider_name = attempt.provider or "unknown"
    provider_failures[provider_name] = provider_failures.get(provider_name, 0) + 1
    failure_count = provider_failures[provider_name]
    fail_entry(
        session,
        entry,
        worker_id=worker_id,
        error=f"[{category.value}] {exc}",
        retry_delay_seconds=_retry_delay(entry.attempt_count),
        retryable=will_retry,
    )
    if notification.failed_at is None and not will_retry:
        notification.failed_at = datetime.now(timezone.utc)

    # Only activate configured fallback channels after the primary send is
    # terminal. Stable idempotency prevents duplicate fallback emails if the
    # worker replays the same failed outbox entry.
    fallback_channels = set((notification.metadata_json or {}).get("policy_fallback_channels") or [])
    fallback_email = str((notification.metadata_json or {}).get("fallback_email_recipient") or "").strip().lower()
    if (
        not will_retry
        and notification.channel == CommunicationChannel.SMS.value
        and "email" in fallback_channels
        and fallback_email
    ):
        try:
            from .application.notification_service import NotificationService
            variables = dict(notification.metadata_json or {})
            subject = str(variables.get("fallback_email_subject") or "PesaGuard transaction alert")[:200]
            message = str(variables.get("fallback_email_message") or notification.message)[:12000]
            NotificationService(session, build_resend_email_provider()).enqueue(NotificationRequest(
                tenant_id=notification.tenant_id,
                recipient=fallback_email,
                message=message,
                channel=CommunicationChannel.EMAIL,
                priority=CommunicationPriority(notification.priority),
                template_id=notification.template_id,
                idempotency_key=f"{notification.id}:fallback:email"[:255],
                variables={"purpose": "transactional", "subject": subject, "title": subject,
                           "fallback_for_notification": notification.id},
                correlation_id=notification.correlation_id,
                trace_id=notification.trace_id,
            ))
        except Exception:
            logger.exception("Configured Resend fallback email could not be queued for notification=%s", notification.id)

    if publish_events:
        _publish_transition(notification, provider_name, notification.provider_message_id)
    if failure_count >= _PROVIDER_FAILURE_THRESHOLD:
        provider_failures[provider_name] = 0
        try:
            report_incident(
                session,
                category="provider",
                title=f"Repeated {category.value} failures from {provider_name}",
                fingerprint=f"provider_degradation_{provider_name}",
                severity="high",
                tenant_id=notification.tenant_id,
                metrics={"error_category": category.value, "provider": provider_name, "consecutive_failures": failure_count},
                summary=f"Worker {worker_id} observed repeated consecutive failures; circuit breaker and failover policy are active.",
            )
        except Exception:
            logger.exception("failed to record provider degradation incident")


def _report_sla_breach_if_needed(session: Session, notification: CommunicationNotification) -> None:
    try:
        created_at = notification.created_at
        if created_at is None:
            return
        breach = sla_breach(created_at, notification.priority or "normal")
        if breach is None:
            return
        report_incident(
            session,
            category="sla",
            title=f"Notification SLA breach ({notification.priority} priority)",
            fingerprint=f"sla_breach_{notification.tenant_id}_{notification.priority}",
            severity="high" if notification.priority in {"critical", "high"} else "medium",
            tenant_id=notification.tenant_id,
            metrics=breach,
            summary=f"Queue latency {breach['actual_seconds']}s exceeded the {breach['target_seconds']}s target for {notification.priority} notifications.",
            affected_count=1,
        )
    except Exception:
        logger.exception("failed to evaluate notification SLA breach")


def _publish_transition(notification: CommunicationNotification, provider: str, provider_message_id: str | None) -> None:
    try:
        from .events import build_status_event, publish_status_event

        publish_status_event(build_status_event(
            notification.status,
            notification_id=notification.id,
            tenant_id=notification.tenant_id,
            provider=provider,
            provider_message_id=provider_message_id,
            correlation_id=notification.correlation_id,
            trace_id=notification.trace_id,
        ))
    except Exception:
        logger.debug("status event publication skipped", exc_info=True)


def _commit_notification_offset(consumer, message) -> None:
    """Commit only the record that was durably processed, never prefetched offsets."""
    from kafka.structs import OffsetAndMetadata, TopicPartition
    partition = TopicPartition(message.topic, message.partition)
    consumer.commit({partition: OffsetAndMetadata(message.offset + 1, "")})


def _persist_notification_event_dead_letter(
    session: Session, message, payload: dict[str, Any], *,
    error_code: str, error_detail: str, tenant_id: str | None = None,
    event_id: str | None = None,
) -> None:
    """Persist a malformed Kafka record before acknowledging its source offset."""
    from .notification_engine import NotificationEventDeadLetter
    existing = session.query(NotificationEventDeadLetter).filter_by(
        source_topic=message.topic,
        source_partition=message.partition,
        source_offset=message.offset,
    ).one_or_none()
    if existing is not None:
        return
    session.add(NotificationEventDeadLetter(
        tenant_id=tenant_id,
        source_topic=message.topic,
        source_partition=message.partition,
        source_offset=message.offset,
        event_id=event_id,
        error_code=error_code[:64],
        error_detail=error_detail[:500],
        payload=payload,
        status="open",
    ))


def _expand_transaction_event_for_recipients(session: Session, source_event: dict[str, Any]) -> list[dict[str, Any]]:
    """Fan out a committed transaction event only to explicitly configured tenant recipients."""
    from .notification_engine import TenantNotificationSettings

    tenant_id = str(source_event.get("tenant_id") or "").strip()
    if not tenant_id or str(source_event.get("event_type") or "") != "transaction.received":
        return []
    settings = session.query(TenantNotificationSettings).filter_by(tenant_id=tenant_id).one_or_none()
    if settings is None or not settings.enabled:
        return []
    recipients = settings.recipient_user_ids or []
    payload = source_event.get("payload") if isinstance(source_event.get("payload"), dict) else {}
    event_id = str(source_event.get("event_id") or "").strip()
    if not event_id:
        return []
    context = {
        "amount": payload.get("TransAmount") or payload.get("amount"),
        "currency": payload.get("Currency") or payload.get("currency") or "KES",
        "transaction_id": source_event.get("aggregate_id") or payload.get("TransID") or payload.get("trans_id"),
        "status": "provider_reported",
        "title": "M-Pesa transaction received",
        "summary": "A provider-reported M-Pesa transaction was received and is awaiting reconciliation.",
    }
    return [
        {
            "event": "transaction.received",
            "event_id": event_id,
            "tenant_id": tenant_id,
            "recipient": str(user_id),
            "recipient_user_id": str(user_id),
            "delivery_channel": "multi",
            "context": context,
            "occurred_at": source_event.get("occurred_at"),
            "correlation_id": source_event.get("correlation_id"),
            "trace_id": (source_event.get("metadata") or {}).get("trace_id") if isinstance(source_event.get("metadata"), dict) else None,
        }
        for user_id in recipients
        if isinstance(user_id, str) and user_id.strip()
    ]


def _commit_notification_offset(consumer, message) -> None:
    """Commit only the record that was durably processed, never prefetched offsets."""
    from kafka.structs import OffsetAndMetadata, TopicPartition
    partition = TopicPartition(message.topic, message.partition)
    consumer.commit({partition: OffsetAndMetadata(message.offset + 1, "")})


def _persist_notification_event_dead_letter(
    session: Session, message, payload: dict[str, Any], *,
    error_code: str, error_detail: str, tenant_id: str | None = None,
    event_id: str | None = None,
) -> None:
    """Persist a malformed Kafka record before acknowledging its source offset."""
    from .notification_engine import NotificationEventDeadLetter
    existing = session.query(NotificationEventDeadLetter).filter_by(
        source_topic=message.topic,
        source_partition=message.partition,
        source_offset=message.offset,
    ).one_or_none()
    if existing is not None:
        return
    session.add(NotificationEventDeadLetter(
        tenant_id=tenant_id,
        source_topic=message.topic,
        source_partition=message.partition,
        source_offset=message.offset,
        event_id=event_id,
        error_code=error_code[:64],
        error_detail=error_detail[:500],
        payload=payload,
        status="open",
    ))


def consume_notification_events(session_factory: Callable[[], Session], *, provider_factory: Callable[[], Any] | None = None) -> None:
    """Consume direct notification requests and committed transaction events."""
    from kafka import KafkaConsumer

    provider_factory = provider_factory or build_sms_provider
    notification_topic = os.getenv("PESAGUARD_NOTIFICATION_TOPIC", "pesaguard.notifications.requested")
    transaction_topic = os.getenv("PESAGUARD_NOTIFICATION_TRANSACTION_TOPIC", os.getenv("KAFKA_TOPIC_TRANSACTIONS", "pesaguard.transactions.raw"))
    topics = list(dict.fromkeys([notification_topic, transaction_topic]))
    consumer = KafkaConsumer(
        *topics,
        bootstrap_servers=os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092"),
        group_id=os.getenv("PESAGUARD_NOTIFICATION_GROUP", "pesaguard-communications"),
        enable_auto_commit=False,
        max_poll_records=1,
        auto_offset_reset=os.getenv("PESAGUARD_NOTIFICATION_AUTO_OFFSET_RESET", "latest"),
    )
    try:
        for message in consumer:
            session = session_factory()
            try:
                raw_value = message.value
                try:
                    if isinstance(raw_value, bytes):
                        source_event = json.loads(raw_value.decode("utf-8"))
                    elif isinstance(raw_value, str):
                        source_event = json.loads(raw_value)
                    else:
                        source_event = raw_value
                except (UnicodeDecodeError, json.JSONDecodeError):
                    raw_bytes = raw_value if isinstance(raw_value, bytes) else str(raw_value).encode("utf-8")
                    _persist_notification_event_dead_letter(
                        session, message,
                        {"raw_base64": base64.b64encode(raw_bytes).decode("ascii")},
                        error_code="INVALID_JSON",
                        error_detail="Notification event is not valid UTF-8 JSON",
                    )
                    session.commit()
                    _commit_notification_offset(consumer, message)
                    continue

                if not isinstance(source_event, dict) or not str(source_event.get("tenant_id") or "").strip():
                    safe_payload = source_event if isinstance(source_event, dict) else {
                        "raw_base64": base64.b64encode(
                            raw_value if isinstance(raw_value, bytes) else str(raw_value).encode("utf-8")
                        ).decode("ascii")
                    }
                    _persist_notification_event_dead_letter(
                        session, message, safe_payload,
                        error_code="INVALID_EVENT_ENVELOPE",
                        error_detail="Kafka event requires a JSON object and tenant_id",
                        tenant_id=str(source_event.get("tenant_id") or "")[:128] if isinstance(source_event, dict) else None,
                        event_id=str(source_event.get("event_id") or source_event.get("id") or "")[:128] if isinstance(source_event, dict) else None,
                    )
                    session.commit()
                    _commit_notification_offset(consumer, message)
                    continue

                if message.topic == transaction_topic:
                    if not str(source_event.get("event_type") or "") or not str(source_event.get("event_id") or "") or not isinstance(source_event.get("payload"), dict):
                        _persist_notification_event_dead_letter(
                            session, message, source_event,
                            error_code="INVALID_TRANSACTION_EVENT",
                            error_detail="Transaction event is missing event_type",
                            tenant_id=str(source_event.get("tenant_id") or "")[:128],
                            event_id=str(source_event.get("event_id") or "")[:128],
                        )
                        session.commit()
                        _commit_notification_offset(consumer, message)
                        continue
                    normalized_events = _expand_transaction_event_for_recipients(session, source_event)
                else:
                    event_name = str(source_event.get("event") or "").strip()
                    if not event_name:
                        _persist_notification_event_dead_letter(
                            session, message, source_event,
                            error_code="INVALID_NOTIFICATION_EVENT",
                            error_detail="Notification event is missing event name",
                            tenant_id=str(source_event.get("tenant_id") or "")[:128],
                            event_id=str(source_event.get("event_id") or source_event.get("id") or "")[:128],
                        )
                        session.commit()
                        _commit_notification_offset(consumer, message)
                        continue
                    has_recipient = any(str(source_event.get(key) or "").strip() for key in (
                        "recipient_user_id", "user_id", "recipient", "recipient_email", "recipient_phone",
                    ))
                    if not has_recipient:
                        _persist_notification_event_dead_letter(
                            session, message, source_event,
                            error_code="MISSING_RECIPIENT",
                            error_detail="Notification event has no explicit user or verified contact recipient",
                            tenant_id=str(source_event.get("tenant_id") or "")[:128],
                            event_id=str(source_event.get("event_id") or source_event.get("id") or "")[:128],
                        )
                        session.commit()
                        _commit_notification_offset(consumer, message)
                        continue
                    normalized_events = [dict(source_event)]

                channel_failures = []
                for event in normalized_events:
                    event = dict(event)
                    event_id = str(event.get("event_id") or event.get("id") or
                                    f"{message.topic}:{message.partition}:{message.offset}")
                    tenant_id = str(event.get("tenant_id") or "").strip()
                    delivery_channel = event.get("delivery_channel")
                    # The event contract's recipient field is a user ID for push/multi delivery.
                    user_id = str(
                        event.get("recipient_user_id") or event.get("user_id")
                        or (event.get("recipient") if delivery_channel in {"push", "multi", "all"} else "")
                        or ""
                    ).strip()
                    identity = None
                    if user_id:
                        from models import UserIdentity
                        identity = session.query(UserIdentity).filter_by(
                            tenant_id=tenant_id, user_id=user_id, status="ACTIVE",
                        ).one_or_none()
                        if identity is None:
                            logger.info("Skipping notification for inactive or cross-tenant recipient user_id=%s", user_id)
                            continue
                        event["recipient_user_id"] = user_id
                        if identity.email_verified and identity.email:
                            event["recipient_email"] = identity.email
                        if identity.phone_verified and identity.phone:
                            event["recipient_phone"] = identity.phone

                    # Only verified tenant email identities receive transaction digests.
                    verified_email = None
                    from models import UserIdentity
                    supplied_email = str(event.get("recipient_email") or "").strip().lower()
                    if supplied_email:
                        verified_identity = session.query(UserIdentity).filter_by(
                            tenant_id=tenant_id, email=supplied_email, email_verified=True, status="ACTIVE",
                        ).one_or_none()
                        if verified_identity is not None:
                            verified_email = verified_identity.email
                    if user_id and identity is not None and identity.email_verified and identity.email:
                        verified_email = identity.email

                    event_context = _notification_event_context(event)
                    event_name_for_digest = str(event.get("event") or "")
                    if verified_email and event_name_for_digest in {"transaction.received", "transaction.completed", "transaction.failed", "transaction.reversed", "transaction.mismatch"}:
                        from .notification_engine import get_or_create_settings, record_digest_event
                        settings = get_or_create_settings(session, tenant_id)
                        try:
                            amount = event_context.get("amount") or "0"
                            currency = str(event_context.get("currency") or settings.currency).upper()
                            amount_decimal = Decimal(str(amount))
                            threshold = Decimal(str(settings.high_value_threshold))
                            configured_currency = str(settings.currency).upper()
                            if currency != configured_currency or amount_decimal < threshold:
                                outcome = (
                                    "reported" if event_name_for_digest == "transaction.received"
                                    else "failed" if event_name_for_digest in {"transaction.failed", "transaction.mismatch"}
                                    else "success"
                                )
                                record_digest_event(
                                    session, tenant_id=tenant_id, recipient=verified_email, event_id=event_id,
                                    event_type=event_name_for_digest, amount=amount_decimal, currency=currency,
                                    outcome=outcome,
                                    payload={"transaction_id": event_context.get("transaction_id") or event_context.get("resource_id")},
                                    occurred_at=_event_occurred_at(event, event_context),
                                )
                        except (ValueError, TypeError, ArithmeticError):
                            logger.warning("Digest event rejected for tenant=%s event_id=%s", tenant_id, event_id)

                    delivery_refs: dict[str, dict[str, Any]] = {}
                    failed_channels = []
                    event_name = str(event.get("event") or "")
                    push_event_types = {
                        "transaction.received": "transaction_received",
                        "transaction.failed": "transaction_failed",
                        "transaction.mismatch": "reconciliation_exception",
                        "reconciliation.exception_created": "reconciliation_exception",
                        "reconciliation.completed": "reconciliation_completed",
                        "report.ready": "report_ready",
                        "fraud.suspected": "security_alert",
                        "fraud.confirmed": "security_alert",
                        "fraud.blocked": "security_alert",
                        "security.mfa_required": "security_alert",
                        "provider.degraded": "integration_unavailable",
                        "provider.failed": "integration_unavailable",
                    }
                    push_event_type = push_event_types.get(event_name)
                    if delivery_channel in {None, "", "push", "multi", "all"} and push_event_type and user_id:
                        from .notification_engine import TenantNotificationSettings
                        tenant_settings = session.query(TenantNotificationSettings).filter_by(tenant_id=tenant_id).one_or_none()
                        mandatory_security_event = event_name.startswith(("security.", "fraud."))
                        push_enabled = mandatory_security_event or tenant_settings is None or (
                            bool(tenant_settings.enabled) and tenant_settings.channels_enabled.get("in_app", True)
                        )
                        if push_enabled:
                            from .application.notification_service import NotificationService
                            from .core.enums import CommunicationChannel
                            from .providers.factory import build_default_provider_for_channel
                            title_body = {
                                "transaction_received": ("M-Pesa activity received", "A provider-reported M-Pesa transaction was received. Open PesaGuard to review."),
                                "transaction_failed": ("Transaction failed", "A transaction failed and requires review. Open PesaGuard for details."),
                                "reconciliation_exception": ("Reconciliation needs attention", "A reconciliation exception requires review. Open PesaGuard to investigate."),
                                "reconciliation_completed": ("Reconciliation completed", "A reconciliation run has completed. Open PesaGuard to review the results."),
                                "report_ready": ("Report is ready", "A requested report is ready to view in PesaGuard."),
                                "security_alert": ("Security alert", "A security event requires your attention. Open PesaGuard to review."),
                                "integration_unavailable": ("M-Pesa connection issue", "The M-Pesa integration is unavailable. Check PesaGuard for status."),
                            }[push_event_type]
                            try:
                                NotificationService(session, build_default_provider_for_channel(CommunicationChannel.PUSH)).enqueue(NotificationRequest(
                                    tenant_id=tenant_id,
                                    recipient=user_id,
                                    message=title_body[1],
                                    channel=CommunicationChannel.PUSH,
                                    priority=CommunicationPriority.HIGH if push_event_type in {"security_alert", "integration_unavailable", "reconciliation_exception"} else CommunicationPriority.NORMAL,
                                    idempotency_key=f"fcm:{event_id}:{user_id}",
                                    variables={"event_type": push_event_type, "event_id": event_id},
                                    correlation_id=event.get("correlation_id"),
                                    trace_id=event.get("trace_id"),
                                ))
                            except Exception as exc:
                                failed_channels.append(f"push:{type(exc).__name__}")
                    if delivery_channel != "push":
                        channel_event_id = f"{event_id}:{user_id}" if user_id else event_id
                        if delivery_channel in {None, "", "sms", "textbee", "africas_talking", "multi", "all"}:
                            try:
                                sms_id = _enqueue_policy_sms_event(session, {**event, "event_id": channel_event_id}, provider_factory)
                                if sms_id:
                                    delivery_refs["sms"] = {"status": "queued", "notification_id": sms_id}
                            except Exception as exc:
                                failed_channels.append(f"sms:{type(exc).__name__}")
                                delivery_refs["sms"] = {"status": "failed", "reason": "enqueue_failed"}
                        if delivery_channel in {None, "", "email", "multi", "all"}:
                            try:
                                email_id = _enqueue_policy_email_event(session, {**event, "event_id": channel_event_id})
                                if email_id:
                                    delivery_refs["email"] = {"status": "queued", "notification_id": email_id}
                            except Exception as exc:
                                failed_channels.append(f"email:{type(exc).__name__}")
                                delivery_refs["email"] = {"status": "failed", "reason": "enqueue_failed"}
                        if delivery_channel in {None, "", "webhook", "multi", "all"}:
                            try:
                                webhook_id = _enqueue_policy_webhook_event(session, {**event, "event_id": event_id}, event_id)
                                if webhook_id:
                                    delivery_refs["webhook"] = {"status": "queued", "notification_id": webhook_id}
                            except Exception as exc:
                                failed_channels.append(f"webhook:{type(exc).__name__}")
                                delivery_refs["webhook"] = {"status": "failed", "reason": "enqueue_failed"}
                    _enqueue_dashboard_in_app_event(session, event, event_id, delivery_refs=delivery_refs)
                    if failed_channels:
                        channel_failures.append({
                            "event": {**event, "event_id": event_id},
                            "channels": failed_channels,
                        })
                if channel_failures:
                    first_event = channel_failures[0]["event"]
                    _persist_notification_event_dead_letter(
                        session, message,
                        {"failed_deliveries": channel_failures},
                        error_code="CHANNEL_ENQUEUE_FAILED",
                        error_detail="One or more notification channels could not be enqueued; correct configuration and replay the notification.",
                        tenant_id=tenant_id,
                        event_id=str(first_event.get("event_id") or event_id),
                    )
                session.commit()
                _commit_notification_offset(consumer, message)
            except Exception:
                session.rollback()
                logger.exception(
                    "Notification event processing failed; Kafka offset left uncommitted",
                    extra={"topic": message.topic, "partition": message.partition, "offset": message.offset},
                )
                raise
            finally:
                session.close()
    finally:
        consumer.close()

def run_worker(session_factory: Callable[[], Session], *, provider_factory: Callable[[], Any] | None = None) -> None:
    """Run the durable outbox loop; Kafka ingestion is enabled separately by configuration."""
    from .governor import RateGovernor, default_provider_rate_per_minute

    worker_id = f"{socket.gethostname()}-{uuid.uuid4().hex[:8]}"
    interval = max(1, int(os.getenv("PESAGUARD_OUTBOX_POLL_SECONDS", "5")))
    history_check_interval = max(60, int(os.getenv("PESAGUARD_TEXTBEE_HISTORY_CHECK_SECONDS", "3600")))
    last_history_check = 0.0
    governor = RateGovernor(provider_rates={"africas_talking": default_provider_rate_per_minute()})
    while True:
        session = session_factory()
        try:
            from .notification_engine import queue_due_digests
            try:
                queued_digests = queue_due_digests(session, provider_factory=build_resend_email_provider, limit=25)
                if queued_digests:
                    session.commit()
                    logger.info("Queued %s notification digests", queued_digests)
            except Exception:
                session.rollback()
                logger.exception("Notification digest scheduler failed")
            processed = process_outbox_once(session, provider_factory=provider_factory, worker_id=worker_id)
            if processed:
                wait = governor.wait_seconds("africas_talking")
                if wait > 0:
                    time.sleep(min(wait, interval))
            if time.monotonic() - last_history_check >= history_check_interval:
                try:
                    from .textbee_polling import sweep_textbee_message_history

                    recovered = sweep_textbee_message_history(session)
                    if recovered:
                        logger.info("Recovered %s inbound Textbee SMS messages from history", recovered)
                except Exception:
                    logger.exception("Textbee message history recovery sweep failed")
                last_history_check = time.monotonic()
        finally:
            session.close()
        time.sleep(interval)


_SESSION_ENGINE = None
_SESSION_MAKER = None


def _session_factory() -> Session:
    """Reuse one bounded SQLAlchemy pool per worker process instead of leaking engines."""
    global _SESSION_ENGINE, _SESSION_MAKER
    if _SESSION_MAKER is None:
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker

        pool_size = max(1, int(os.getenv("PESAGUARD_COMMUNICATIONS_DB_POOL_SIZE", "5")))
        max_overflow = max(0, int(os.getenv("PESAGUARD_COMMUNICATIONS_DB_MAX_OVERFLOW", "5")))
        _SESSION_ENGINE = create_engine(
            required_env("DATABASE_URL"),
            pool_pre_ping=True,
            pool_recycle=1800,
            pool_size=pool_size,
            max_overflow=max_overflow,
        )
        try:
            from metrics import instrument_engine_query_timing
            instrument_engine_query_timing(_SESSION_ENGINE)
        except Exception:
            logger.debug("Communications worker engine query timing instrumentation skipped.", exc_info=True)
        _SESSION_MAKER = sessionmaker(bind=_SESSION_ENGINE, expire_on_commit=False)
    return _SESSION_MAKER()



def _retry_delay(attempt: int) -> int:
    base = max(1, int(os.getenv("PESAGUARD_COMMUNICATION_RETRY_BASE_SECONDS", "5")))
    maximum = max(base, int(os.getenv("PESAGUARD_COMMUNICATION_RETRY_MAX_SECONDS", "600")))
    jitter_ratio = min(1.0, max(0.0, float(os.getenv("PESAGUARD_COMMUNICATION_RETRY_JITTER", "0.25"))))
    delay = min(maximum, base * (2 ** max(0, attempt - 1)))
    return max(1, int(delay + random.uniform(0, delay * jitter_ratio)))


if __name__ == "__main__":
    run_worker(lambda: _session_factory())
