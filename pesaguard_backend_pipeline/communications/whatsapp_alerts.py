"""Workspace opt-in, durable Reawap alerts, and matched delivery receipts."""

from __future__ import annotations

import hashlib
import logging
import os
import re
import uuid
from dataclasses import replace
from datetime import UTC, datetime, timedelta

from sqlalchemy.exc import IntegrityError

from pesaguard_backend_pipeline.models import Organization, OrganizationMembership, UserAccount, UserIdentity
from pesaguard.modules.notifications.models import (
    CommunicationDeliveryReport, CommunicationNotification, CommunicationWebhookEvent,
)
from pesaguard_backend_pipeline.communications.application.notification_service import NotificationService
from pesaguard_backend_pipeline.communications.core.enums import CommunicationChannel, CommunicationPriority
from pesaguard_backend_pipeline.communications.core.exceptions import PermanentCommunicationError
from pesaguard_backend_pipeline.communications.core.interfaces import NotificationRequest
from pesaguard_backend_pipeline.communications.core.state_machine import can_transition, transition
from pesaguard_backend_pipeline.communications.providers.factory import build_default_provider_for_channel

logger = logging.getLogger(__name__)
PROVIDER = "reawap"
PREFERENCES_KEY = "whatsapp_workspace_alerts_v1"
DEFAULT_EVENTS = {
    "urgent_reconciliation": True,
    "high_risk": True,
    "mpesa_connection": True,
    "daily_digest": False,
}
_ALERTS = {
    "urgent_reconciliation": ("urgent_reconciliation", "A payment record needs urgent review.", "/reconciliation"),
    "high_risk": ("high_risk", "Unusual activity was flagged for review.", "/app/risk/alerts"),
    "mpesa_degraded": ("mpesa_connection", "An M-Pesa connection check failed. Payment records may be delayed.", "/dashboard"),
    "mpesa_recovered": ("mpesa_connection", "An authenticated M-Pesa callback was received after a connection issue.", "/dashboard"),
    "daily_digest": ("daily_digest", "Your daily reconciliation summary is ready.", "/reconciliation"),
}
_PHONE = re.compile(r"\+[1-9][0-9]{7,14}\Z")
_ROUTING_KEY = re.compile(r"wa-user:[a-f0-9]{64}\Z")


def _routing_key(tenant, organization, user):
    return "wa-user:" + hashlib.sha256(repr((tenant, organization, user)).encode()).hexdigest()


class _QueueOnlyProvider:
    name = PROVIDER

    def validate_recipient(self, channel, recipient):
        if channel is not CommunicationChannel.WHATSAPP or not _ROUTING_KEY.fullmatch(recipient):
            raise ValueError("A scoped WhatsApp routing key is required.")
        return recipient


def receipt_scope() -> tuple[str, str, str] | None:
    from pesaguard.core.config.environment import runtime_environment

    if runtime_environment() in {"production", "prod"} and os.getenv(
        "PESAGUARD_REAWAP_PRODUCTION_APPROVED", ""
    ).strip() != "1":
        return None
    tenant = os.getenv("PESAGUARD_REAWAP_PILOT_TENANT_ID", "").strip()
    organization = os.getenv("PESAGUARD_REAWAP_PILOT_ORGANIZATION_ID", "").strip()
    number_id = os.getenv("PESAGUARD_REAWAP_NUMBER_ID", "").strip()
    if not all((tenant, organization, number_id)) or tenant == "default":
        return None
    return tenant, organization, number_id


def _scope() -> tuple[str, str, str] | None:
    return receipt_scope() if os.getenv("PESAGUARD_REAWAP_ENABLED", "").strip() == "1" else None


def _as_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _verified_phone(identity) -> tuple[str, str] | None:
    if (
        identity is None or identity.status != "ACTIVE" or identity.phone_verified is not True
        or not isinstance(identity.phone, str) or not _PHONE.fullmatch(identity.phone)
        or identity.phone_verified_at is None
    ):
        return None
    version = f"{identity.phone}:{_as_utc(identity.phone_verified_at).isoformat()}"
    return identity.phone, hashlib.sha256(version.encode()).hexdigest()


def _attributes(account) -> dict:
    return dict(account.attributes) if isinstance(account.attributes, dict) else {}


def _membership(session, tenant_id, organization_id, user_id):
    return session.query(OrganizationMembership).join(
        Organization,
        (Organization.id == OrganizationMembership.organization_id)
        & (Organization.tenant_id == OrganizationMembership.tenant_id),
    ).filter(
        OrganizationMembership.tenant_id == tenant_id,
        OrganizationMembership.organization_id == organization_id,
        OrganizationMembership.user_id == user_id,
        OrganizationMembership.active.is_(True),
        OrganizationMembership.role.in_(("owner", "analyst")),
        Organization.status == "active",
    ).one_or_none()


def _identity(session, account, *, lock=False):
    q = session.query(UserIdentity).filter_by(tenant_id=account.tenant_id, user_id=account.id)
    return (q.with_for_update() if lock else q).one_or_none()


def _preferences(account, organization_id) -> dict:
    all_preferences = _attributes(account).get(PREFERENCES_KEY)
    result = all_preferences.get(organization_id) if isinstance(all_preferences, dict) else None
    return result if isinstance(result, dict) else {}


def _persist_preferences(account, organization_id, *, phone_binding, opt_in, events, number_id=None):
    attributes = _attributes(account)
    current = attributes.get(PREFERENCES_KEY)
    current = dict(current) if isinstance(current, dict) else {}
    current[organization_id] = {
        "phone_binding": phone_binding,
        "number_id": number_id,
        "opt_in": opt_in,
        "events": events,
        "updated_at": datetime.now(UTC).isoformat(),
    }
    attributes[PREFERENCES_KEY] = current
    account.attributes = attributes


def parse_preference_payload(payload):
    if not isinstance(payload, dict) or set(payload) not in (
        {"whatsapp_opt_in"}, {"whatsapp_opt_in", "events"},
    ) or not isinstance(payload["whatsapp_opt_in"], bool):
        raise ValueError("whatsapp_opt_in must be a boolean.")
    events = payload.get("events")
    if "events" in payload and (
        not isinstance(events, dict)
        or set(events) != set(DEFAULT_EVENTS)
        or any(not isinstance(value, bool) for value in events.values())
    ):
        raise ValueError("events must include one boolean for each supported alert.")
    return payload["whatsapp_opt_in"], events


def preference_state(session, account, organization_id, *, update=None):
    scope = _scope()
    eligible = (
        bool(organization_id)
        and _attributes(account).get("email_verified") is True
        and _membership(session, account.tenant_id, organization_id, account.id) is not None
    )
    available = bool(scope and scope[:2] == (account.tenant_id, organization_id) and eligible)
    phone = _verified_phone(_identity(session, account, lock=update is not None))
    saved = _preferences(account, organization_id)
    saved_events = saved.get("events") if isinstance(saved.get("events"), dict) else {}
    events = {key: saved_events.get(key, fallback) is True for key, fallback in DEFAULT_EVENTS.items()}
    sender = receipt_scope()
    opt_in = bool(phone and sender and saved.get("opt_in") is True
                  and saved.get("phone_binding") == phone[1] and saved.get("number_id") == sender[2])
    if update is not None:
        enabled, selected = update
        if enabled and not available:
            raise PermissionError("WhatsApp alerts are not available for this workspace.")
        if enabled and phone is None:
            raise PermissionError("Verify your current phone number before enabling WhatsApp alerts.")
        if organization_id:
            if selected is not None:
                events = selected
            _persist_preferences(
                account, organization_id, phone_binding=phone[1] if enabled else None,
                opt_in=enabled, events=events, number_id=scope[2] if enabled else None,
            )
        opt_in = enabled
    return {"available": available, "phone_verified": phone is not None,
            "whatsapp_opt_in": opt_in, "events": events}


def _account(session, tenant, user, *, lock=False):
    q = session.query(UserAccount).filter_by(tenant_id=tenant, id=user, status="active")
    return (q.with_for_update() if lock else q).one_or_none()


def _authorized_phone(session, account, organization_id, preference_key, *, lock=False):
    if account is None or _attributes(account).get("email_verified") is not True:
        return None
    if _membership(session, account.tenant_id, organization_id, account.id) is None:
        return None
    phone = _verified_phone(_identity(session, account, lock=lock))
    consent = _preferences(account, organization_id)
    scope = _scope()
    if not scope or not phone or consent.get("opt_in") is not True or (
        consent.get("phone_binding"), consent.get("number_id")
    ) != (phone[1], scope[2]):
        return None
    configure = consent.get("events")
    if not isinstance(configure, dict) or configure.get(preference_key) is not True:
        return None
    return phone


def queue_alert(session, *, tenant_id, organization_id, user_id, event_id, kind):
    """Persist one safe operational alert. No provider call or batch data in this transaction."""
    scope = _scope()
    if not scope or scope[:2] != (tenant_id, organization_id) or kind not in _ALERTS or not event_id:
        return None
    preference_key, body, path = _ALERTS[kind]
    digest = hashlib.sha256(repr((tenant_id, organization_id, user_id, kind, event_id)).encode()).hexdigest()
    key = f"reawap:{digest}"
    try:
        with session.begin_nested():
            account = _account(session, tenant_id, user_id, lock=True)
            phone = _authorized_phone(session, account, organization_id, preference_key, lock=True)
            if phone is None:
                return None
            from pesaguard_backend_pipeline.communications.urls import app_url

            previous = session.query(CommunicationNotification).filter_by(
                tenant_id=tenant_id, idempotency_key=key,
            ).one_or_none()
            if previous is not None:
                return previous
            routing_key = _routing_key(tenant_id, organization_id, user_id)
            limit = session.query(CommunicationNotification.id).filter(
                CommunicationNotification.tenant_id == tenant_id,
                CommunicationNotification.provider == PROVIDER,
                CommunicationNotification.recipient == routing_key,
                CommunicationNotification.created_at >= datetime.now(UTC) - timedelta(hours=1),
            ).limit(10).all()
            if len(limit) == 10:
                return None
            return NotificationService(session, _QueueOnlyProvider()).enqueue(NotificationRequest(
                tenant_id=tenant_id, recipient=routing_key, message=f"PesaGuard: {body} {app_url(path)}",
                channel=CommunicationChannel.WHATSAPP,
                priority=CommunicationPriority.NORMAL if kind == "daily_digest" else CommunicationPriority.HIGH,
                template_id=f"whatsapp.{kind}", idempotency_key=key,
                variables={"organization_id": organization_id, "user_id": user_id, "kind": kind,
                           "phone_binding": phone[1], "number_id": scope[2], "purpose": "workspace_alert",
                           "recipient_hash": hashlib.sha256(phone[0].encode()).hexdigest()},
            ))
    except IntegrityError:
        # The existing unique tenant/idempotency key suppresses concurrent enqueue.
        return session.query(CommunicationNotification).filter_by(tenant_id=tenant_id, idempotency_key=key).one_or_none()
    except Exception:
        # A notification must never roll back an otherwise valid financial event.
        logger.warning("WhatsApp alert was not queued", exc_info=False)
        return None


def queue_reconciliation_alerts(session, *, tenant_id, organization_id, event_id, kind):
    scope = _scope()
    if not scope or scope[:2] != (tenant_id, organization_id):
        return
    members = session.query(OrganizationMembership.user_id).filter(
        OrganizationMembership.tenant_id == tenant_id,
        OrganizationMembership.organization_id == organization_id,
        OrganizationMembership.active.is_(True),
        OrganizationMembership.role.in_(("owner", "analyst")),
    ).order_by(OrganizationMembership.user_id).all()
    for (user_id,) in members:
        queue_alert(session, tenant_id=tenant_id, organization_id=organization_id,
                    user_id=user_id, event_id=event_id, kind=kind)


def deliver_alert(session, notification, request):
    metadata = notification.metadata_json or {}
    kind = metadata.get("kind")
    scope = _scope()
    if not scope or scope != (notification.tenant_id, metadata.get("organization_id"), metadata.get("number_id")):
        raise PermanentCommunicationError("WhatsApp pilot is not configured.", code="PROVIDER_NOT_CONFIGURED")
    if kind not in _ALERTS or notification.template_id != f"whatsapp.{kind}" or notification.provider != PROVIDER:
        raise PermanentCommunicationError("Notification is outside the permitted WhatsApp alert types.", code="VALIDATION_ERROR")
    account = _account(session, notification.tenant_id, metadata.get("user_id"), lock=True)
    phone = _authorized_phone(session, account, metadata["organization_id"], _ALERTS[kind][0], lock=True)
    if (
        phone is None or phone[1] != metadata.get("phone_binding")
        or _routing_key(notification.tenant_id, metadata["organization_id"], metadata.get("user_id")) != notification.recipient
        or hashlib.sha256(phone[0].encode()).hexdigest() != metadata.get("recipient_hash")
    ):
        raise PermanentCommunicationError("WhatsApp alert consent is no longer current.", code="WHATSAPP_CONSENT_REVOKED")
    first_attempt = notification.first_provider_attempt_at
    if first_attempt and _as_utc(first_attempt) + timedelta(hours=23) <= datetime.now(UTC):
        raise PermanentCommunicationError("WhatsApp safe replay period has ended.", code="WHATSAPP_REPLAY_EXPIRED")
    api_key = os.getenv("PESAGUARD_REAWAP_API_KEY", "").strip()
    if not api_key:
        raise PermanentCommunicationError("WhatsApp sending is not configured.", code="PROVIDER_NOT_CONFIGURED")
    from pesaguard_backend_pipeline.communications.providers.reawap import ReawapWhatsAppProvider

    return ReawapWhatsAppProvider(api_key, expected_number_id=scope[2]).send(
        replace(request, recipient=phone[0]),
    )


def enqueue_email_fallback(session, notification):
    """Preserve existing emails and queue once for critical pilot alerts that lack one."""
    meta = notification.metadata_json or {}
    if meta.get("kind") not in {"urgent_reconciliation", "high_risk"}:
        return
    account = _account(session, notification.tenant_id, meta.get("user_id"))
    if (
        account is None or _attributes(account).get("email_verified") is not True or not account.email
        or _membership(session, notification.tenant_id, meta.get("organization_id"), account.id) is None
    ):
        return
    provider = build_default_provider_for_channel(CommunicationChannel.EMAIL)
    NotificationService(session, provider).enqueue(NotificationRequest(
        tenant_id=notification.tenant_id, recipient=account.email, message=notification.message,
        channel=CommunicationChannel.EMAIL, priority=CommunicationPriority.HIGH,
        idempotency_key=f"{notification.idempotency_key}:email",
        variables={"purpose": "workspace_alert", "subject": "PesaGuard: review required"},
    ))


def process_verified_event(session, event, *, payload_hash):
    scope = receipt_scope()
    if not scope or scope[2] != event.number_id:
        raise ValueError("Unexpected Reawap sender.")
    now = datetime.now(UTC)
    existing = session.query(CommunicationWebhookEvent).filter_by(
        provider=PROVIDER, provider_event_id=event.event_id, event_type=event.kind,
    ).one_or_none()
    if existing is not None:
        return
    # Persist only routing evidence, never bodies, OTPs, or phone numbers.
    data = {"number_id": event.number_id, "message_id": event.message_id, "status": event.status}
    if event.recipient:
        data["recipient_hash"] = hashlib.sha256(event.recipient.encode()).hexdigest()
    event_row = CommunicationWebhookEvent(
        id=f"reawap_{uuid.uuid4().hex}", tenant_id=scope[0], provider=PROVIDER,
        provider_event_id=event.event_id, event_type=event.kind, payload=data,
        payload_hash=payload_hash, processing_status="pending", signature_valid=1, received_at=now,
    )
    try:
        with session.begin_nested():
            session.add(event_row)
            session.flush()
    except IntegrityError:
        return
    if event.opt_out:
        identities = session.query(UserIdentity.user_id).filter_by(
            tenant_id=scope[0], phone=event.recipient, phone_verified=True,
        ).all()
        for (user_id,) in identities:
            account = session.query(UserAccount).filter_by(
                tenant_id=scope[0], id=user_id,
            ).with_for_update().one_or_none()
            if account is None:
                continue
            saved = _preferences(account, scope[1])
            if saved.get("opt_in") is True and saved.get("number_id") == scope[2]:
                _persist_preferences(account, scope[1], phone_binding=None, opt_in=False,
                                     events=saved.get("events") or DEFAULT_EVENTS.copy())
        event_row.processing_status = event_row.status = "processed"
        event_row.processed_at = now
    elif event.status in {"sent", "delivered", "read", "failed"} and event.message_id:
        _apply_receipt(session, event_row, scope, now)
    else:
        event_row.processing_status = event_row.status = "ignored"
        event_row.processed_at = now


def _apply_receipt(session, event_row, scope, now):
    data = event_row.payload or {}
    targets = session.query(CommunicationNotification).filter_by(
        tenant_id=scope[0], channel=CommunicationChannel.WHATSAPP.value, provider=PROVIDER,
        provider_message_id=data.get("message_id"),
    ).limit(2).with_for_update().all()
    if not targets:
        return  # Acceptance may be committed after this receipt; worker will replay.
    if (
        len(targets) != 1 or data.get("number_id") != scope[2]
        or (targets[0].metadata_json or {}).get("number_id") != scope[2]
        or not data.get("recipient_hash")
        or data["recipient_hash"] != (targets[0].metadata_json or {}).get("recipient_hash")
    ):
        event_row.processing_status = event_row.status = "ignored"
        event_row.processed_at = now
        return
    notification = targets[0]
    status = {"read": "opened"}.get(data.get("status"), data.get("status"))
    if status not in {"sent", "delivered", "opened", "failed"}:
        event_row.processing_status = event_row.status = "ignored"
        event_row.processed_at = now
        return
    if notification.status != status and can_transition(notification.status, status):
        notification.status = transition(notification.status, status)
        notification.provider_outcome = {"sent": "accepted", "failed": "failed"}.get(status, "delivered")
        notification.provider_outcome_at = now
        notification.updated_at = now
        if status in {"delivered", "opened"} and notification.delivered_at is None:
            notification.delivered_at = now
        elif status == "failed":
            notification.failed_at = now
            enqueue_email_fallback(session, notification)
    session.add(CommunicationDeliveryReport(
        id=f"reawap_{uuid.uuid4().hex}", notification_id=notification.id, tenant_id=scope[0],
        provider=PROVIDER, provider_event_id=event_row.provider_event_id, status=status,
        raw_payload={key: value for key, value in data.items() if key != "recipient_hash"},
        received_at=event_row.received_at,
        delivered_at=notification.delivered_at if status in {"delivered", "opened"} else None,
    ))
    event_row.processing_status = event_row.status = "processed"
    event_row.processed_at = now


def replay_pending_receipts(session, *, limit=50):
    scope = receipt_scope()
    if not scope:
        return
    now = datetime.now(UTC)
    pending = session.query(CommunicationWebhookEvent).filter_by(
        provider=PROVIDER, tenant_id=scope[0], processing_status="pending",
    ).order_by(CommunicationWebhookEvent.received_at).limit(limit).with_for_update(skip_locked=True).all()
    for event_row in pending:
        if _as_utc(event_row.received_at) < now - timedelta(hours=24):
            event_row.processing_status = event_row.status = "ignored"
            event_row.processed_at = now
        else:
            _apply_receipt(session, event_row, scope, now)
    if pending:
        session.commit()
