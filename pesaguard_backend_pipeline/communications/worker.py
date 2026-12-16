from __future__ import annotations

from environment import required_env

import json
import logging
import os
import socket
import uuid
import random
from datetime import datetime, timezone
from typing import Any, Callable

from sqlalchemy import text as sql_text
from sqlalchemy.orm import Session

import time
from .core.enums import CommunicationChannel, CommunicationPriority
from .core.error_categories import ProviderErrorCategory, category_for_exception, is_retryable
from .core.interfaces import NotificationRequest
from .core.state_machine import transition
from .core.exceptions import CommunicationError, PermanentCommunicationError
from .cost import build_cost
from .incidents import report_incident, sla_breach
from .models import CommunicationAttempt, CommunicationNotification
from .marketing_email import is_marketing_email, marketing_is_current
from .outbox import claim_entries, complete_entry, fail_entry
from .providers.factory import build_default_provider_for_channel


def _enqueue_policy_sms_event(session: Session, event: dict[str, Any], provider_factory: Callable[[], Any]) -> bool:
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
    from .application.notification_service import NotificationService

    tenant_id = str(event.get("tenant_id") or "").strip()
    event_name = str(event.get("event") or "").strip()
    context = event.get("context") if isinstance(event.get("context"), dict) else {}
    generic_recipient = str(event.get("recipient") or "").strip()
    recipient = str(event.get("recipient_email") or context.get("recipient_email") or (generic_recipient if "@" in generic_recipient else "")).strip().lower()
    if not tenant_id or not event_name or not recipient:
        return False
    from .policy import NotificationPolicyEngine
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
from .providers.factory import build_sms_provider, build_resend_email_provider

logger = logging.getLogger(__name__)

_PROVIDER_FAILURE_THRESHOLD = max(1, int(os.getenv("PESAGUARD_COMMUNICATION_PROVIDER_INCIDENT_THRESHOLD", "10")))
_MAX_ATTEMPTS_DEFAULT = 5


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
    entries = claim_entries(session, worker_id=worker_id, limit=limit)
    provider_failures: dict[str, int] = {}
    for entry in entries:
        notification = session.query(CommunicationNotification).filter_by(id=entry.notification_id).one()
        notification.status = transition(notification.status, "processing")
        marketing = is_marketing_email(notification.channel, notification.template_id, notification.metadata_json)
        if (
            not _queued_email_is_current(session, notification)
            or (marketing and not marketing_is_current(session, notification))
        ):
            notification.status = transition(notification.status, "cancelled")
            complete_entry(session, entry, worker_id=worker_id)
            session.commit()
            continue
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
            if channel is CommunicationChannel.SMS:
                raise PermanentCommunicationError(
                    "SMS notifications are not supported",
                    code="SMS_NOT_SUPPORTED",
                )
            if channel is CommunicationChannel.PUSH:
                from .providers.factory import build_default_provider_for_channel
                provider = build_default_provider_for_channel(channel)
            elif use_configured_provider_factory and channel is CommunicationChannel.EMAIL:
                if (
                    marketing or notification.provider == "centralized_email"
                    or notification.template_id == "onboarding.application_submission_confirmation"
                ):
                    from .providers.email import CentralizedTransactionalEmailProvider
                    provider = CentralizedTransactionalEmailProvider()
                else:
                    from .providers.factory import build_default_provider_for_channel
                    provider = build_default_provider_for_channel(channel)
            else:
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
            result = provider.send(request)
            latency_ms = int((datetime.now(timezone.utc) - started_at).total_seconds() * 1000)
            notification.provider = result.provider
            notification.provider_message_id = result.provider_message_id
            notification.status = transition(notification.status, result.status)
            if notification.submitted_at is None and notification.status in {"accepted", "submitted", "sent"}:
                notification.submitted_at = datetime.now(timezone.utc)
            attempt.status = result.status
            attempt.provider = result.provider
            attempt.provider_message_id = result.provider_message_id
            attempt.latency_ms = latency_ms
            attempt.completed_at = datetime.now(timezone.utc)
            complete_entry(session, entry, worker_id=worker_id)
            _mark_public_contact_delivery(session, notification)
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


def _queued_email_is_current(session: Session, notification: CommunicationNotification) -> bool:
    # Import the canonical module only when relevant. This worker also has a
    # supported legacy top-level communications import during isolated startup.
    if notification.template_id == "onboarding.workspace_activated":
        from pesaguard_backend_pipeline.communications.onboarding_events import workspace_activation_email_is_current

        return workspace_activation_email_is_current(session, notification)
    from pesaguard_backend_pipeline.communications.lifecycle import TEMPLATES, enabled, lifecycle_reminder_is_current
    from pesaguard_backend_pipeline.communications.team_invitation_reminders import TEAM_INVITATION_REMINDER_TEMPLATE, team_invitation_reminder_is_current

    if notification.template_id == TEAM_INVITATION_REMINDER_TEMPLATE:
        return enabled() and team_invitation_reminder_is_current(session, notification)
    if notification.template_id in TEMPLATES:
        return enabled() and lifecycle_reminder_is_current(session, notification, now=datetime.now(timezone.utc))
    return True


def schedule_reminders_once(session: Session, *, after: str = "", invitations: bool = True) -> str:
    from pesaguard_backend_pipeline.communications.lifecycle import enabled, enqueue_due_lifecycle_reminders
    from pesaguard_backend_pipeline.communications.team_invitation_reminders import enqueue_due_team_invitation_reminders

    if not enabled():
        return ""
    # Serialize planner transactions across existing worker replicas.
    if session.get_bind().dialect.name == "postgresql" and not session.execute(
        sql_text("SELECT pg_try_advisory_xact_lock(826047112)")
    ).scalar():
        return after
    now = datetime.now(timezone.utc)
    _, cursor = enqueue_due_lifecycle_reminders(session, now=now, after=after)
    if invitations:
        enqueue_due_team_invitation_reminders(session, now=now)
    return cursor


def _mark_public_contact_delivery(session: Session, notification: CommunicationNotification) -> None:
    metadata = notification.metadata_json or {}
    enquiry_id = metadata.get("contact_enquiry_id")
    purpose = metadata.get("purpose")
    if notification.tenant_id != "pesaguard-public-contact" or not enquiry_id:
        return

    from models import PublicContactEnquiry, PublicContactMessage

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

    from models import PublicContactMessage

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
    latency_ms = int((datetime.now(timezone.utc) - started_at).total_seconds() * 1000)
    max_attempts = entry.max_attempts or _MAX_ATTEMPTS_DEFAULT
    will_retry = bool(exc.retryable and is_retryable(category) and entry.attempt_count < max_attempts)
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
            from .application.notification_service import NotificationService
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
                from .application.notification_service import NotificationService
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
                    from .core.enums import CommunicationChannel
                    from .providers.factory import build_default_provider_for_channel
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
    from .governor import RateGovernor, default_provider_rate_per_minute

    worker_id = f"{socket.gethostname()}-{uuid.uuid4().hex[:8]}"
    interval = max(1, int(os.getenv("PESAGUARD_OUTBOX_POLL_SECONDS", "5")))
    governor = RateGovernor(provider_rates={"africas_talking": default_provider_rate_per_minute()})
    next_page = next_invites = 0.0
    cursor = ""
    while True:
        session = session_factory()
        try:
            tick = time.monotonic()
            if tick >= next_page:
                try:
                    invites_due = tick >= next_invites
                    next_cursor = schedule_reminders_once(session, after=cursor, invitations=invites_due)
                    session.commit()
                    cursor = next_cursor
                    if invites_due:
                        next_invites = tick + 900
                    next_page = tick + (10 if cursor else 900)
                except Exception:
                    session.rollback()
                    logger.exception("Lifecycle reminder planner failed; normal outbox delivery continues.")
                    next_page = tick + 60
            processed = process_outbox_once(session, provider_factory=provider_factory, worker_id=worker_id)
            if processed:
                wait = governor.wait_seconds("africas_talking")
                if wait > 0:
                    time.sleep(min(wait, interval))
        except Exception:
            session.rollback()
            logger.exception("Communications outbox pass failed; will retry.")
        finally:
            session.close()
        time.sleep(interval)


def _session_factory() -> Session:
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    engine = create_engine(required_env("DATABASE_URL"), pool_pre_ping=True)
    try:
        from metrics import instrument_engine_query_timing
        instrument_engine_query_timing(engine)
    except Exception:
        logger.debug("Communications worker engine query timing instrumentation skipped.", exc_info=True)
    return sessionmaker(bind=engine, expire_on_commit=False)()


def _retry_delay(attempt: int) -> int:
    base = max(1, int(os.getenv("PESAGUARD_COMMUNICATION_RETRY_BASE_SECONDS", "5")))
    maximum = max(base, int(os.getenv("PESAGUARD_COMMUNICATION_RETRY_MAX_SECONDS", "600")))
    jitter_ratio = min(1.0, max(0.0, float(os.getenv("PESAGUARD_COMMUNICATION_RETRY_JITTER", "0.25"))))
    delay = min(maximum, base * (2 ** max(0, attempt - 1)))
    return max(1, int(delay + random.uniform(0, delay * jitter_ratio)))


if __name__ == "__main__":
    run_worker(lambda: _session_factory())
