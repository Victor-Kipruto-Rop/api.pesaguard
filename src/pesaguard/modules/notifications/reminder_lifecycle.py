"""Invalidate delivery capabilities when an identity credential ends."""

from datetime import datetime, timezone

from sqlalchemy.orm import Session

from pesaguard_backend_pipeline.models import EmailNotification
from pesaguard.modules.notifications.models import (
    CommunicationEmailDeliveryCapability,
    CommunicationNotification,
    CommunicationOutboxEntry,
)


def _audit_record(session: Session, notification: CommunicationNotification) -> EmailNotification | None:
    audit_id = str((notification.metadata_json or {}).get("email_notification_id") or "")
    if not audit_id:
        return None
    return session.query(EmailNotification).filter_by(
        id=audit_id,
        tenant_id=notification.tenant_id,
    ).one_or_none()


def _invalidate_capabilities(
    session: Session,
    capabilities: list[CommunicationEmailDeliveryCapability],
    *,
    now: datetime,
) -> int:
    from communications.core.state_machine import transition

    for capability in capabilities:
        notification = session.query(CommunicationNotification).filter_by(
            id=capability.notification_id,
            tenant_id=capability.tenant_id,
        ).with_for_update().one_or_none()
        if notification is not None:
            unresolved = notification.provider_outcome == "outcome_unknown"
            target_status = "dead_letter" if unresolved else "cancelled"
            try:
                notification.status = transition(notification.status, target_status)
            except ValueError:
                notification.status = target_status
            notification.updated_at = now
            entry = session.query(CommunicationOutboxEntry).filter_by(
                notification_id=notification.id,
                tenant_id=notification.tenant_id,
            ).with_for_update().one_or_none()
            if entry is not None and entry.status != "completed":
                entry.status = "dead_letter" if unresolved else "completed"
                entry.completed_at = None if unresolved else now
                entry.leased_by = None
                entry.lease_expires_at = None
                entry.last_error = (
                    "provider outcome unknown; credential lifecycle ended"
                    if unresolved
                    else "secure reminder credential lifecycle ended"
                )
            audit = _audit_record(session, notification)
            if audit is not None:
                audit.status = "failed" if unresolved else "cancelled"
                audit.delivery_status = "unknown" if unresolved else "cancelled"
                audit.error_message = (
                    "PROVIDER_OUTCOME_UNKNOWN"
                    if unresolved
                    else "REMINDER_EVENT_INVALIDATED"
                )
                audit.failed_at = now if unresolved else None
                audit.delivery_updated_at = now
        session.delete(capability)
    return len(capabilities)


def cancel_secure_reminders_for_otp(
    session: Session,
    challenge_id: str,
) -> int:
    now = datetime.now(timezone.utc)
    capabilities = (
        session.query(CommunicationEmailDeliveryCapability)
        .filter_by(related_token_id=challenge_id)
        .with_for_update(skip_locked=True)
        .all()
    )
    return _invalidate_capabilities(session, capabilities, now=now)


def cancel_secure_reminders_for_invitation(
    session: Session,
    invitation_id: str,
) -> int:
    now = datetime.now(timezone.utc)
    capabilities = (
        session.query(CommunicationEmailDeliveryCapability)
        .filter_by(related_invitation_id=invitation_id)
        .with_for_update(skip_locked=True)
        .all()
    )
    return _invalidate_capabilities(session, capabilities, now=now)
