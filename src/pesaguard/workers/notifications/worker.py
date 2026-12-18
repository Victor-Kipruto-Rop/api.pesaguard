from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

from pesaguard_backend_pipeline.environment import required_env

import json
import logging
import os
import socket
import uuid
import random
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from sqlalchemy.orm import Session
from sqlalchemy import or_

import time
from pesaguard.infrastructure.database import create_database_engine, create_session_factory
from communications.core.enums import CommunicationChannel, CommunicationPriority
from communications.core.error_categories import ProviderErrorCategory, category_for_exception, is_retryable
from communications.core.interfaces import NotificationRequest
from communications.core.state_machine import transition
from communications.core.exceptions import CommunicationError, PermanentCommunicationError
from communications.cost import build_cost
from communications.incidents import report_incident, sla_breach
from pesaguard.modules.notifications.models import (
    CommunicationAttempt,
    CommunicationEmailDeliveryCapability,
    CommunicationNotification,
)
from communications.outbox import claim_entries, complete_entry, fail_entry
from communications.providers.factory import build_default_provider_for_channel


def _enqueue_policy_sms_event(session: Session, event: dict[str, Any], provider_factory: Callable[[], Any]) -> bool:
    """Enqueue SMS only when the event policy explicitly selects SMS.

    This is the final guard against accidentally turning high-volume ingestion
    or successful transaction events into one message per ledger row.
    """
    from communications.application.notification_service import NotificationService
    from communications.policy import NotificationPolicyEngine

    tenant_id = str(event.get("tenant_id") or "").strip()
    event_name = str(event.get("event") or "").strip()
    if not tenant_id or not event_name:
        return False
    context = event.get("context") if isinstance(event.get("context"), dict) else {}
    recipient = str(event.get("recipient") or "").strip()
    if not recipient or "@" in recipient:
        return False
    # Never trust tenant policy overrides embedded in a Kafka event payload.
    # The default server-side policy is fail-closed for routine transactions.
    decision = NotificationPolicyEngine().decide(
        event_name,
        tenant_id=tenant_id,
        context=context,
    )
    if CommunicationChannel.SMS not in decision.channels:
        return False

    event_id = str(event.get("event_id") or event.get("id") or "").strip()
    if not event_id:
        return False
    message = context.get("message")
    if not isinstance(message, str) or not message.strip():
        message = str(decision.template or event_name)
    NotificationService(session, provider_factory()).enqueue(NotificationRequest(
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
    return True


def _enqueue_policy_email_event(session: Session, event: dict[str, Any]) -> bool:
    """Queue targeted policy-approved email using the shared durable outbox."""
    from communications.application.notification_service import NotificationService

    tenant_id = str(event.get("tenant_id") or "").strip()
    event_name = str(event.get("event") or "").strip()
    context = event.get("context") if isinstance(event.get("context"), dict) else {}
    if event_name == "email.catalog":
        from pesaguard_backend_pipeline.communications.email_catalog import queue_catalog_email

        action_url = context.get("action_url")
        if action_url is not None and not isinstance(action_url, str):
            raise ValueError("email.catalog action_url must be a string.")
        notification = queue_catalog_email(
            session,
            key=str(context.get("template_key") or ""),
            tenant_id=tenant_id,
            recipient_user_id=str(event.get("recipient") or ""),
            event_id=str(event.get("event_id") or event.get("id") or ""),
            action_url=action_url,
            details=context.get("event_details"),
            template_variables=context.get("template_variables"),
            event_timestamp=event.get("occurred_at"),
        )
        return notification is not None
    generic_recipient = str(event.get("recipient") or "").strip()
    recipient = str(event.get("recipient_email") or context.get("recipient_email") or (generic_recipient if "@" in generic_recipient else "")).strip().lower()
    if not tenant_id or not event_name or not recipient:
        return False
    from communications.policy import NotificationPolicyEngine
    decision = NotificationPolicyEngine().decide(event_name, tenant_id=tenant_id, context=context)
    if CommunicationChannel.EMAIL not in decision.channels:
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
    NotificationService(session, provider).enqueue(NotificationRequest(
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
    return True
from communications.providers.factory import build_sms_provider, build_resend_email_provider

logger = logging.getLogger(__name__)

_PROVIDER_FAILURE_THRESHOLD = max(1, int(os.getenv("PESAGUARD_COMMUNICATION_PROVIDER_INCIDENT_THRESHOLD", "10")))
_MAX_ATTEMPTS_DEFAULT = 5


def reconcile_provider_outcomes(
    session: Session,
    *,
    limit: int = 50,
) -> int:
    """Reconcile unknown notifications by provider message ID using the official API."""
    now = datetime.now(timezone.utc)
    rows = session.query(CommunicationNotification).filter(
        CommunicationNotification.provider == "resend",
        CommunicationNotification.provider_outcome == "outcome_unknown",
        CommunicationNotification.provider_message_id.is_not(None),
        or_(
            CommunicationNotification.provider_reconciliation_due_at.is_(None),
            CommunicationNotification.provider_reconciliation_due_at <= now,
        ),
    ).order_by(CommunicationNotification.created_at.asc()).limit(limit).all()
    reconciled = 0
    for notification in rows:
        try:
            from pesaguard_backend_pipeline.communications.providers.resend import (
                ResendEmailProvider,
            )
            provider = ResendEmailProvider()
            result = provider.get_email(str(notification.provider_message_id))
            reconciled += 1
            notification.provider_reconciliation_due_at = now + timedelta(minutes=15)
            notification.updated_at = now
            if not result.get("found"):
                notification.last_provider_error_code = "PROVIDER_MESSAGE_NOT_FOUND"
                continue
            last_event = str(result.get("last_event") or "").strip().lower()
            if last_event == "delivered":
                notification.provider_outcome = "delivered"
                notification.status = "delivered"
                notification.delivered_at = notification.delivered_at or now
            elif last_event == "bounced":
                notification.provider_outcome = "bounced"
                notification.status = "bounced"
            elif last_event == "complained":
                notification.provider_outcome = "complained"
                notification.status = "complained"
            elif last_event == "failed":
                notification.provider_outcome = "failed"
                notification.status = "failed"
            elif last_event in {"sent", "queued", "scheduled", "accepted"}:
                notification.provider_outcome = "accepted"
                notification.status = "accepted"
            notification.provider_outcome_at = now
            notification.provider_reconciliation_due_at = None
            capability = session.query(CommunicationEmailDeliveryCapability).filter_by(
                notification_id=notification.id,
                tenant_id=notification.tenant_id,
            ).one_or_none()
            if capability is not None and last_event in {
                "delivered",
                "bounced",
                "complained",
                "failed",
            }:
                session.delete(capability)
        except Exception as exc:
            notification.last_provider_error_code = str(
                getattr(exc, "code", "PROVIDER_RECONCILIATION_REQUEST_ERROR")
            )[:64]
            notification.provider_reconciliation_due_at = now + timedelta(minutes=15)
            notification.updated_at = now
    session.commit()
    return reconciled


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
    from pesaguard_backend_pipeline.communications.whatsapp_alerts import (
        deliver_alert, enqueue_email_fallback, replay_pending_receipts,
    )

    reconcile_provider_outcomes(session, limit=25)
    try:
        replay_pending_receipts(session)
    except Exception:
        session.rollback()
        logger.warning("Reawap receipt reconciliation did not complete")
    entries = claim_entries(session, worker_id=worker_id, limit=limit)
    if entries:
        session.commit()
    provider_failures: dict[str, int] = {}
    for entry in entries:
        notification = session.query(CommunicationNotification).filter_by(id=entry.notification_id).one()
        if notification.provider_outcome in {
            "accepted",
            "delivered",
            "bounced",
            "complained",
            "failed",
        }:
            entry.status = "completed"
            entry.completed_at = datetime.now(timezone.utc)
            entry.leased_by = None
            entry.lease_expires_at = None
            session.commit()
            continue
        notification.status = transition(notification.status, "processing")
        _report_sla_breach_if_needed(session, notification)
        started_at = datetime.now(timezone.utc)
        if notification.first_provider_attempt_at is None:
            notification.first_provider_attempt_at = started_at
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
        session.commit()
        if (
            notification.provider_outcome == "outcome_unknown"
            and notification.channel != CommunicationChannel.WHATSAPP.value
            and not _can_safely_replay_resend_request(notification)
        ):
            notification.status = transition(notification.status, "dead_letter")
            notification.provider_reconciliation_due_at = None
            entry.status = "dead_letter"
            entry.last_error = (
                "provider outcome remains unknown beyond the safe Resend idempotency window"
            )
            entry.leased_by = None
            entry.lease_expires_at = None
            attempt.status = "outcome_unknown"
            attempt.error_code = notification.last_provider_error_code
            attempt.error_detail = "provider outcome could not be established within the safe replay window"
            attempt.completed_at = datetime.now(timezone.utc)
            from pesaguard.workers.notifications.secure_reminders import (
                is_secure_reminder,
                record_secure_reminder_failure,
            )
            if is_secure_reminder(notification):
                record_secure_reminder_failure(
                    session,
                    notification,
                    error_code=notification.last_provider_error_code or "PROVIDER_OUTCOME_UNKNOWN",
                    will_retry=False,
                )
            session.commit()
            continue
        try:
            channel = CommunicationChannel(notification.channel)
            if channel is CommunicationChannel.SMS:
                raise PermanentCommunicationError(
                    "SMS notifications are not supported",
                    code="SMS_NOT_SUPPORTED",
                )
            from pesaguard.workers.notifications.secure_reminders import (
                deliver_secure_reminder,
                finalize_secure_reminder_acceptance,
                is_secure_reminder,
            )
            secure_reminder = is_secure_reminder(notification)
            if secure_reminder:
                result = deliver_secure_reminder(session, notification)
                if result is None:
                    attempt.status = (
                        "outcome_unknown"
                        if notification.provider_outcome == "outcome_unknown"
                        else notification.status
                    )
                    attempt.completed_at = datetime.now(timezone.utc)
                    if notification.provider_outcome == "outcome_unknown":
                        entry.status = "dead_letter"
                        entry.last_error = (
                            "secure credential became invalid while provider outcome remained unknown"
                        )
                        entry.leased_by = None
                        entry.lease_expires_at = None
                    else:
                        complete_entry(session, entry, worker_id=worker_id)
                    session.commit()
                    continue
            else:
                if channel is CommunicationChannel.PUSH:
                    from communications.providers.factory import build_default_provider_for_channel
                    provider = build_default_provider_for_channel(channel)
                elif use_configured_provider_factory and channel is CommunicationChannel.EMAIL:
                    if notification.template_id in {
                        "onboarding.application_submission_confirmation",
                        "onboarding.workspace_activated",
                    } or str(notification.template_id or "").startswith("email.catalog."):
                        from communications.providers.email import CentralizedTransactionalEmailProvider
                        provider = CentralizedTransactionalEmailProvider()
                    else:
                        from communications.providers.factory import build_default_provider_for_channel
                        provider = build_default_provider_for_channel(channel)
                elif channel is not CommunicationChannel.WHATSAPP:
                    provider = provider_factory()
                variables = dict(notification.metadata_json or {})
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
                result = (
                    deliver_alert(session, notification, request)
                    if channel is CommunicationChannel.WHATSAPP
                    else provider.send(request)
                )
            latency_ms = int((datetime.now(timezone.utc) - started_at).total_seconds() * 1000)
            notification.provider = result.provider
            notification.provider_message_id = result.provider_message_id
            notification.provider_outcome = "accepted"
            notification.provider_outcome_at = datetime.now(timezone.utc)
            notification.provider_reconciliation_due_at = None
            notification.last_provider_error_code = None
            notification.status = transition(notification.status, result.status)
            if notification.submitted_at is None and notification.status in {"accepted", "submitted", "sent"}:
                notification.submitted_at = datetime.now(timezone.utc)
            attempt.status = result.status
            attempt.provider = result.provider
            attempt.provider_message_id = result.provider_message_id
            attempt.latency_ms = latency_ms
            attempt.completed_at = datetime.now(timezone.utc)
            complete_entry(session, entry, worker_id=worker_id)
            if secure_reminder:
                finalize_secure_reminder_acceptance(session, notification)
                try:
                    from pesaguard.infrastructure.observability.metrics import (
                        record_notification_reminder_metric,
                    )
                    reminder_type = (
                        "verification"
                        if notification.template_id == "email.secure.verification_reminder"
                        else "invitation"
                    )
                    record_notification_reminder_metric(reminder_type, "submitted")
                except Exception:
                    pass
            _mark_public_contact_delivery(session, notification)
            if publish_events:
                _publish_transition(notification, result.provider, result.provider_message_id)
        except CommunicationError as exc:
            _handle_send_failure(session, notification=notification, entry=entry, attempt=attempt, exc=exc,
                                 worker_id=worker_id, started_at=started_at, publish_events=publish_events,
                                 provider_failures=provider_failures)
            if (
                notification.channel == CommunicationChannel.WHATSAPP.value
                and entry.status == "dead_letter"
                and not exc.retryable
                and notification.provider_outcome != "outcome_unknown"
                and exc.code in {"PROVIDER_REJECTED", "PROVIDER_NOT_CONFIGURED", "INVALID_RECIPIENT"}
            ):
                try:
                    with session.begin_nested():
                        enqueue_email_fallback(session, notification)
                except Exception:
                    logger.warning("Definitive WhatsApp fallback could not be queued")
        except Exception as exc:
            code = str(getattr(exc, "code", "") or "PROVIDER_UNAVAILABLE")
            retryable = bool(getattr(exc, "retryable", True))
            wrapped = CommunicationError(
                str(exc),
                code=code,
                retryable=retryable,
                status_code=getattr(exc, "status_code", None),
            )
            _handle_send_failure(session, notification=notification, entry=entry, attempt=attempt, exc=wrapped,
                                 worker_id=worker_id, started_at=started_at, publish_events=publish_events,
                                 provider_failures=provider_failures)
        session.commit()
    return len(entries)


def _mark_public_contact_delivery(session: Session, notification: CommunicationNotification) -> None:
    metadata = notification.metadata_json or {}
    enquiry_id = metadata.get("contact_enquiry_id")
    purpose = metadata.get("purpose")
    if notification.tenant_id != "pesaguard-public-contact" or not enquiry_id:
        return

    from pesaguard_backend_pipeline.models import PublicContactEnquiry, PublicContactMessage

    enquiry = session.query(PublicContactEnquiry).filter_by(id=enquiry_id).one_or_none()
    if enquiry is None:
        logger.warning("Contact enquiry %s no longer exists for notification %s.", enquiry_id, notification.id)
        return
    if purpose == "public_contact_team":
        enquiry.notification_sent = True
    elif purpose == "public_contact_acknowledgement":
        enquiry.acknowledgement_sent = True
    message_id = metadata.get("contact_message_id")
    if message_id:
        message = session.query(PublicContactMessage).filter_by(
            id=message_id,
            enquiry_id=enquiry.id,
        ).one_or_none()
        if message is not None:
            message.email_delivery_status = "accepted"
            message.email_provider = notification.provider
            message.email_message_id = notification.provider_message_id


def _mark_public_contact_delivery_failure(
    session: Session,
    notification: CommunicationNotification,
    *,
    will_retry: bool,
) -> None:
    metadata = notification.metadata_json or {}
    enquiry_id = metadata.get("contact_enquiry_id")
    message_id = metadata.get("contact_message_id")
    if notification.tenant_id != "pesaguard-public-contact" or not enquiry_id or not message_id:
        return

    from pesaguard_backend_pipeline.models import PublicContactMessage

    message = session.query(PublicContactMessage).filter_by(
        id=message_id,
        enquiry_id=enquiry_id,
    ).one_or_none()
    if message is not None:
        message.email_delivery_status = "retrying" if will_retry else "failed"
        message.email_provider = notification.provider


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
    now = datetime.now(timezone.utc)
    latency_ms = int((now - started_at).total_seconds() * 1000)
    max_attempts = entry.max_attempts or _MAX_ATTEMPTS_DEFAULT
    uncertain_codes = {
        "PROVIDER_TIMEOUT",
        "PROVIDER_REQUEST_ERROR",
        "PROVIDER_UNAVAILABLE",
        "PROVIDER_RESPONSE_INVALID",
    }
    outcome_unknown = (
        (
            notification.channel == CommunicationChannel.WHATSAPP.value
            or (
                notification.channel == CommunicationChannel.EMAIL.value
                and notification.template_id in {
                    "email.secure.verification_reminder",
                    "email.secure.invitation_expiring",
                }
            )
        )
        and exc.code in uncertain_codes
    )
    first_attempt = notification.first_provider_attempt_at
    if first_attempt is not None and first_attempt.tzinfo is None:
        first_attempt = first_attempt.replace(tzinfo=timezone.utc)
    resend_retry_window_open = (
        first_attempt is None or now < first_attempt + timedelta(hours=23)
    )
    retry_delay = _retry_delay(entry.attempt_count)
    will_retry = bool(
        exc.retryable
        and is_retryable(category)
        and entry.attempt_count < max_attempts
        and (not outcome_unknown or resend_retry_window_open)
    )
    attempt.status = (
        "outcome_unknown"
        if outcome_unknown
        else "retrying" if will_retry else "dead_letter"
    )
    attempt.error_code = exc.code
    attempt.error_category = category.value
    safe_error = f"{category.value}:{exc.code}"[:160]
    attempt.error_detail = safe_error
    attempt.latency_ms = latency_ms
    attempt.completed_at = now
    notification.last_provider_error_code = exc.code
    if outcome_unknown:
        notification.provider_outcome = "outcome_unknown"
        notification.provider_outcome_at = now
        notification.provider_reconciliation_due_at = (
            now + timedelta(seconds=retry_delay) if will_retry else None
        )
    elif exc.code in {
        "PROVIDER_REJECTED",
        "PROVIDER_NOT_CONFIGURED",
        "PROVIDER_RATE_LIMITED",
        "INVALID_RECIPIENT",
        "VALIDATION_ERROR",
    } and notification.provider_outcome != "outcome_unknown":
        notification.provider_outcome = "submission_rejected"
        notification.provider_outcome_at = now
    provider_name = attempt.provider or "unknown"
    provider_failures[provider_name] = provider_failures.get(provider_name, 0) + 1
    failure_count = provider_failures[provider_name]
    fail_entry(
        session,
        entry,
        worker_id=worker_id,
        error=safe_error,
        retry_delay_seconds=retry_delay,
        retryable=will_retry,
    )
    if notification.template_id in {
        "email.secure.verification_reminder",
        "email.secure.invitation_expiring",
    }:
        from pesaguard.workers.notifications.secure_reminders import (
            record_secure_reminder_failure,
        )

        record_secure_reminder_failure(
            session,
            notification,
            error_code=exc.code,
            will_retry=will_retry,
        )
    _mark_public_contact_delivery_failure(session, notification, will_retry=will_retry)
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
            from communications.application.notification_service import NotificationService
            variables = dict(notification.metadata_json or {})
            subject = str(variables.get("fallback_email_subject") or "PesaGuard transaction alert")[:200]
            message = str(variables.get("fallback_email_message") or notification.message)[:12000]
            NotificationService(
                session,
                build_resend_email_provider(),
            ).enqueue(NotificationRequest(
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
        from communications.events import build_status_event, publish_status_event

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


def consume_notification_events(session_factory: Callable[[], Session], *, provider_factory: Callable[[], Any] | None = None) -> None:
    provider_factory = provider_factory or build_sms_provider
    """Consume notification Kafka events when kafka-python-ng is installed."""
    from kafka import KafkaConsumer

    consumer = KafkaConsumer(
        os.getenv("PESAGUARD_NOTIFICATION_TOPIC", "pesaguard.notifications.requested"),
        bootstrap_servers=os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092"),
        group_id=os.getenv("PESAGUARD_NOTIFICATION_GROUP", "pesaguard-communications"),
        enable_auto_commit=False,
        value_deserializer=lambda value: json.loads(value.decode("utf-8")),
    )
    for message in consumer:
        session = session_factory()
        try:
            event = message.value
            if event.get("recipient"):
                from communications.application.notification_service import NotificationService
                event_name = str(event.get("event") or "")
                push_event_types = {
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
                event_id = str(event.get("event_id") or event.get("id") or
                                f"{message.topic}:{message.partition}:{message.offset}")
                if event.get("delivery_channel") == "push" and push_event_type:
                    from communications.core.enums import CommunicationChannel
                    from communications.providers.factory import build_default_provider_for_channel
                    title_body = {
                        "transaction_failed": ("Transaction failed", "A transaction failed and requires review. Open PesaGuard for details."),
                        "reconciliation_exception": ("Reconciliation needs attention", "A reconciliation exception requires review. Open PesaGuard to investigate."),
                        "reconciliation_completed": ("Reconciliation completed", "A reconciliation run has completed. Open PesaGuard to review the results."),
                        "report_ready": ("Report is ready", "A requested report is ready to view in PesaGuard."),
                        "security_alert": ("Security alert", "A security event requires your attention. Open PesaGuard to review."),
                        "integration_unavailable": ("M-Pesa connection issue", "The M-Pesa integration is unavailable. Check PesaGuard for status."),
                    }[push_event_type]
                    NotificationService(session, build_default_provider_for_channel(CommunicationChannel.PUSH)).enqueue(NotificationRequest(
                        tenant_id=event["tenant_id"],
                        recipient=str(event["recipient"]),
                        message=title_body[1],
                        channel=CommunicationChannel.PUSH,
                        priority=CommunicationPriority.HIGH if push_event_type in {"security_alert", "integration_unavailable", "reconciliation_exception"} else CommunicationPriority.NORMAL,
                        idempotency_key=f"fcm:{event_id}:{event['recipient']}",
                        variables={"event_type": push_event_type, "event_id": event_id},
                        correlation_id=event.get("correlation_id"),
                        trace_id=event.get("trace_id"),
                    ))
                else:
                    delivery_channel = event.get("delivery_channel")
                    if delivery_channel in {"sms", "africas_talking", "multi"}:
                        # Event policy is authoritative: routine transaction.received,
                        # transaction.pending and ordinary transaction.completed events
                        # do not create individual SMS messages.
                        _enqueue_policy_sms_event(session, {**event, "event_id": event_id}, provider_factory)
                    if delivery_channel in {None, "", "email", "multi", "all"}:
                        _enqueue_policy_email_event(session, {**event, "event_id": event_id})
            session.commit()
            consumer.commit()
        except Exception:
            session.rollback()
            logger.exception("Notification event processing failed")
        finally:
            session.close()


def run_worker(session_factory: Callable[[], Session], *, provider_factory: Callable[[], Any] | None = None) -> None:
    """Run the durable outbox loop; Kafka ingestion is enabled separately by configuration."""
    from communications.governor import RateGovernor, default_provider_rate_per_minute

    worker_id = f"{socket.gethostname()}-{uuid.uuid4().hex[:8]}"
    interval = max(1, int(os.getenv("PESAGUARD_OUTBOX_POLL_SECONDS", "5")))
    governor = RateGovernor(provider_rates={"africas_talking": default_provider_rate_per_minute()})
    while True:
        session = session_factory()
        try:
            processed = process_outbox_once(session, provider_factory=provider_factory, worker_id=worker_id)
            if processed:
                wait = governor.wait_seconds("africas_talking")
                if wait > 0:
                    time.sleep(min(wait, interval))
        finally:
            session.close()
        time.sleep(interval)


@contextmanager
def _database_session_factory(database_url: str) -> Iterator[Callable[[], Session]]:
    engine = create_database_engine(
        database_url,
        pool_size=5,
        max_overflow=10,
        connect_timeout=None,
        sqlite_pool_mode="sqlalchemy_default",
    )
    try:
        from metrics import instrument_engine_query_timing
        instrument_engine_query_timing(engine)
    except Exception:
        logger.debug("Communications worker engine query timing instrumentation skipped.", exc_info=True)
    try:
        yield create_session_factory(engine)
    finally:
        engine.dispose()


def main() -> None:
    with _database_session_factory(required_env("DATABASE_URL")) as session_factory:
        run_worker(session_factory)


def _retry_delay(attempt: int) -> int:
    base = max(1, int(os.getenv("PESAGUARD_COMMUNICATION_RETRY_BASE_SECONDS", "5")))
    maximum = max(base, int(os.getenv("PESAGUARD_COMMUNICATION_RETRY_MAX_SECONDS", "600")))
    jitter_ratio = min(1.0, max(0.0, float(os.getenv("PESAGUARD_COMMUNICATION_RETRY_JITTER", "0.25"))))
    delay = min(maximum, base * (2 ** max(0, attempt - 1)))
    return max(1, int(delay + random.uniform(0, delay * jitter_ratio)))


def _can_safely_replay_resend_request(notification: CommunicationNotification) -> bool:
    metadata = notification.metadata_json if isinstance(notification.metadata_json, dict) else {}
    if metadata.get("resend_idempotency_replay_safe") is not True:
        return False
    first_attempt = notification.first_provider_attempt_at
    if first_attempt is None:
        return False
    if first_attempt.tzinfo is None:
        first_attempt = first_attempt.replace(tzinfo=timezone.utc)
    try:
        configured_window = max(
            60,
            int(os.getenv("PESAGUARD_RESEND_IDEMPOTENCY_REPLAY_MAX_AGE_SECONDS", str(23 * 60 * 60))),
        )
    except ValueError:
        configured_window = 23 * 60 * 60
    safe_window = min(23 * 60 * 60, configured_window)
    return datetime.now(timezone.utc) < first_attempt + timedelta(seconds=safe_window)


if __name__ == "__main__":
    main()
