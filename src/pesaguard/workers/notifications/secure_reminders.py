"""Worker-only reconstruction and lifecycle checks for secure reminder emails."""

from __future__ import annotations

import hashlib
import hmac
from datetime import datetime, timezone
from urllib.parse import quote

from sqlalchemy import func
from sqlalchemy.orm import Session

from communications.core.exceptions import (
    CommunicationError,
    PermanentCommunicationError,
    TransientCommunicationError,
)
from communications.core.interfaces import ProviderMessage
from communications.mailer import (
    send_team_invitation_expiring_email,
    send_verification_reminder_email,
)
from pesaguard_backend_pipeline.models import (
    EmailNotification,
    Organization,
    OrganizationInvitation,
    UserAccount,
)
from pesaguard.modules.identity.otp import otp_code_matches
from pesaguard.modules.notifications.models import (
    CommunicationEmailDeliveryCapability,
    CommunicationNotification,
    CommunicationOutboxEntry,
    CommunicationOtpChallenge,
)
from pesaguard.workers.notifications.delivery_capabilities import (
    DeliveryCapabilityError,
    decrypt_delivery_capability,
)

_TEMPLATE_PURPOSES = {
    "email.secure.verification_reminder": "email_verification_reminder",
    "email.secure.invitation_expiring": "invitation_expiring",
}


def is_secure_reminder(notification: CommunicationNotification) -> bool:
    return notification.template_id in _TEMPLATE_PURPOSES


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _audit_record(session: Session, notification: CommunicationNotification) -> EmailNotification | None:
    audit_id = str((notification.metadata_json or {}).get("email_notification_id") or "")
    if not audit_id:
        return None
    return session.query(EmailNotification).filter_by(
        id=audit_id,
        tenant_id=notification.tenant_id,
    ).one_or_none()


def _cancel(
    session: Session,
    notification: CommunicationNotification,
    capability: CommunicationEmailDeliveryCapability,
    *,
    expired: bool,
) -> None:
    from communications.core.state_machine import transition

    unresolved = notification.provider_outcome == "outcome_unknown"
    notification.status = transition(
        notification.status,
        "dead_letter" if unresolved else "expired" if expired else "cancelled",
    )
    notification.updated_at = datetime.now(timezone.utc)
    session.delete(capability)
    audit = _audit_record(session, notification)
    if audit is not None:
        audit.status = "failed" if expired or unresolved else "cancelled"
        audit.delivery_status = (
            "unknown" if unresolved
            else "expired" if expired
            else "cancelled"
        )
        audit.error_message = (
            "PROVIDER_OUTCOME_UNKNOWN" if unresolved
            else "REMINDER_CAPABILITY_EXPIRED" if expired
            else "REMINDER_EVENT_INVALIDATED"
        )
        audit.failed_at = datetime.now(timezone.utc) if expired or unresolved else None
        audit.delivery_updated_at = datetime.now(timezone.utc)


def _get_capability(
    session: Session,
    notification: CommunicationNotification,
) -> CommunicationEmailDeliveryCapability:
    capability = session.query(CommunicationEmailDeliveryCapability).filter_by(
        notification_id=notification.id,
        tenant_id=notification.tenant_id,
    ).with_for_update().one_or_none()
    if capability is None:
        raise PermanentCommunicationError(
            "secure reminder capability is unavailable",
            code="CAPABILITY_UNAVAILABLE",
        )
    expected_purpose = _TEMPLATE_PURPOSES[notification.template_id]
    if capability.purpose != expected_purpose:
        raise PermanentCommunicationError(
            "secure reminder capability purpose is invalid",
            code="CAPABILITY_BINDING_INVALID",
        )
    return capability


def _send_verification_reminder(
    session: Session,
    notification: CommunicationNotification,
    capability: CommunicationEmailDeliveryCapability,
) -> ProviderMessage | None:
    metadata = dict(notification.metadata_json or {})
    challenge_id = str(metadata.get("challenge_id") or "")
    user_id = str(metadata.get("user_id") or "")
    challenge = session.query(CommunicationOtpChallenge).filter_by(
        id=challenge_id,
        tenant_id=notification.tenant_id,
        recipient=notification.recipient.strip().lower(),
        purpose="email_verification",
    ).with_for_update().one_or_none()
    account = session.query(UserAccount).filter_by(
        id=user_id,
        tenant_id=notification.tenant_id,
    ).with_for_update().one_or_none()
    if challenge is None or account is None:
        _cancel(session, notification, capability, expired=False)
        return None

    now = datetime.now(timezone.utc)
    if (
        challenge.consumed_at is not None
        or _utc(challenge.expires_at) <= now
        or challenge.attempts >= challenge.max_attempts
    ):
        _cancel(session, notification, capability, expired=True)
        return None
    attributes = account.attributes if isinstance(account.attributes, dict) else {}
    if (
        account.status not in {"active", "pending_verification"}
        or account.email.strip().lower() != notification.recipient.strip().lower()
        or attributes.get("email_verified") is True
        or (challenge.context_json or {}).get("source") != "scheduled_verification_reminder"
        or (challenge.context_json or {}).get("user_id") != account.id
        or attributes.get("email_verification_reminder_event_id") != metadata.get("event_id")
        or capability.related_token_id != challenge.id
        or _utc(capability.expires_at) != _utc(challenge.expires_at)
    ):
        _cancel(session, notification, capability, expired=False)
        return None
    try:
        payload = decrypt_delivery_capability(capability, notification, now=now)
    except DeliveryCapabilityError as exc:
        try:
            from pesaguard.infrastructure.observability.metrics import (
                record_notification_reminder_metric,
            )
            record_notification_reminder_metric(
                "verification",
                "capability_decryption_failure",
            )
        except Exception:
            pass
        raise PermanentCommunicationError(
            "secure reminder capability could not be authenticated",
            code="CAPABILITY_DECRYPTION_FAILED",
        ) from exc
    code = payload["code"]
    if not otp_code_matches(challenge, code):
        raise PermanentCommunicationError(
            "secure reminder capability does not match its OTP record",
            code="CAPABILITY_TOKEN_MISMATCH",
        )

    result = send_verification_reminder_email(
        to=notification.recipient,
        code=code,
        user_id=user_id,
        challenge_id=challenge_id,
        idempotency_key=notification.idempotency_key,
    )
    return _provider_message(result)


def _send_invitation_reminder(
    session: Session,
    notification: CommunicationNotification,
    capability: CommunicationEmailDeliveryCapability,
) -> ProviderMessage | None:
    metadata = dict(notification.metadata_json or {})
    invitation_id = str(metadata.get("invitation_id") or "")
    invitation = session.query(OrganizationInvitation).filter_by(
        id=invitation_id,
        tenant_id=notification.tenant_id,
    ).with_for_update().one_or_none()
    if invitation is None:
        _cancel(session, notification, capability, expired=False)
        return None
    now = datetime.now(timezone.utc)
    expiry = _utc(invitation.expires_at)
    if invitation.status != "pending" or expiry <= now:
        _cancel(session, notification, capability, expired=expiry <= now)
        return None
    organization = session.query(Organization).filter_by(
        id=invitation.organization_id,
        tenant_id=invitation.tenant_id,
    ).one_or_none()
    invitee_email = str(invitation.email or "").strip().lower()
    latest_invitation = (
        session.query(OrganizationInvitation)
        .filter(
            OrganizationInvitation.tenant_id == invitation.tenant_id,
            OrganizationInvitation.organization_id == invitation.organization_id,
            func.lower(OrganizationInvitation.email) == invitee_email,
        )
        .order_by(
            OrganizationInvitation.created_at.desc(),
            OrganizationInvitation.id.desc(),
        )
        .first()
    )
    if (
        organization is None
        or latest_invitation is None
        or latest_invitation.id != invitation.id
        or invitation.organization_id != metadata.get("organization_id")
        or invitee_email != notification.recipient.strip().lower()
        or capability.related_invitation_id != invitation.id
        or _utc(capability.expires_at) != expiry
        or metadata.get("expires_at") != expiry.isoformat()
        or metadata.get("event_id")
        != f"organization.invitation_expiring:{invitation.tenant_id}:"
        f"{invitation.id}:{expiry.isoformat()}"
    ):
        _cancel(session, notification, capability, expired=False)
        return None
    try:
        payload = decrypt_delivery_capability(capability, notification, now=now)
    except DeliveryCapabilityError as exc:
        try:
            from pesaguard.infrastructure.observability.metrics import (
                record_notification_reminder_metric,
            )
            record_notification_reminder_metric(
                "invitation",
                "capability_decryption_failure",
            )
        except Exception:
            pass
        raise PermanentCommunicationError(
            "secure reminder capability could not be authenticated",
            code="CAPABILITY_DECRYPTION_FAILED",
        ) from exc
    token = payload["token"]
    token_digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    if not hmac.compare_digest(invitation.token_digest, token_digest):
        _cancel(session, notification, capability, expired=False)
        return None

    organization_name = str(metadata.get("organization_name") or "").strip()
    inviter_name = str(metadata.get("inviter_name") or "").strip()
    role = str(metadata.get("role") or "").strip()
    if not organization_name or not inviter_name or not role:
        raise PermanentCommunicationError(
            "secure invitation reminder snapshot is unavailable",
            code="REMINDER_SNAPSHOT_UNAVAILABLE",
        )
    invite_url = "https://app.pesaguard.co.ke/accept-invite?token=" + quote(token, safe="")

    result = send_team_invitation_expiring_email(
        to=notification.recipient,
        invitation_id=invitation.id,
        organization_id=invitation.organization_id,
        workspace_name=organization_name,
        inviter_name=inviter_name,
        role=role,
        invite_url=invite_url,
        expires_at=expiry,
        idempotency_key=notification.idempotency_key,
    )
    return _provider_message(result)


def deliver_secure_reminder(
    session: Session,
    notification: CommunicationNotification,
) -> ProviderMessage | None:
    """Deliver from encrypted capability after checking live credential state.

    None means the event became invalid and was cancelled without submission.
    """
    capability = _get_capability(session, notification)
    if capability.purpose == "email_verification_reminder":
        return _send_verification_reminder(session, notification, capability)
    return _send_invitation_reminder(session, notification, capability)


def finalize_secure_reminder_acceptance(
    session: Session,
    notification: CommunicationNotification,
) -> None:
    capability = session.query(CommunicationEmailDeliveryCapability).filter_by(
        notification_id=notification.id,
        tenant_id=notification.tenant_id,
    ).one_or_none()
    if capability is not None:
        session.delete(capability)
    audit = _audit_record(session, notification)
    if audit is not None:
        audit.status = "sent"
        audit.provider = notification.provider
        audit.provider_message_id = notification.provider_message_id
        audit.delivery_status = "accepted"
        audit.provider_accepted_at = datetime.now(timezone.utc)
        audit.sent_at = audit.provider_accepted_at
        audit.delivery_updated_at = audit.provider_accepted_at


def record_secure_reminder_failure(
    session: Session,
    notification: CommunicationNotification,
    *,
    error_code: str,
    will_retry: bool,
) -> None:
    audit = _audit_record(session, notification)
    if audit is None:
        return
    audit.status = "pending" if will_retry else "failed"
    audit.delivery_status = "retrying" if will_retry else "failed"
    audit.error_message = error_code[:64]
    audit.provider = notification.provider
    audit.failed_at = None if will_retry else datetime.now(timezone.utc)
    audit.delivery_updated_at = datetime.now(timezone.utc)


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


def cleanup_expired_delivery_capabilities(
    session: Session,
    *,
    now: datetime | None = None,
) -> int:
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    capabilities = (
        session.query(CommunicationEmailDeliveryCapability)
        .filter(CommunicationEmailDeliveryCapability.expires_at <= now)
        .with_for_update(skip_locked=True)
        .all()
    )
    for capability in capabilities:
        notification = session.query(CommunicationNotification).filter_by(
            id=capability.notification_id,
            tenant_id=capability.tenant_id,
        ).with_for_update(skip_locked=True).one_or_none()
        if notification is not None and notification.provider_outcome not in {
            "accepted",
            "delivered",
            "bounced",
            "complained",
            "failed",
        }:
            if notification.provider_outcome == "outcome_unknown":
                target_status = "dead_letter"
                entry_status = "dead_letter"
            else:
                target_status = "expired"
                entry_status = "completed"
            from communications.core.state_machine import transition

            try:
                notification.status = transition(notification.status, target_status)
            except ValueError:
                notification.status = target_status
            notification.updated_at = now
            entry = session.query(CommunicationOutboxEntry).filter_by(
                notification_id=notification.id,
                tenant_id=notification.tenant_id,
            ).with_for_update(skip_locked=True).one_or_none()
            if entry is not None and entry.status != "completed":
                entry.status = entry_status
                entry.completed_at = now if entry_status == "completed" else None
                entry.leased_by = None
                entry.lease_expires_at = None
                entry.last_error = (
                    "provider outcome unknown; credential expired before safe reconciliation"
                    if notification.provider_outcome == "outcome_unknown"
                    else "secure reminder capability expired before delivery"
                )
            audit = _audit_record(session, notification)
            if audit is not None:
                audit.status = "failed" if entry_status == "dead_letter" else "failed"
                audit.delivery_status = (
                    "unknown" if entry_status == "dead_letter" else "expired"
                )
                audit.error_message = (
                    "PROVIDER_OUTCOME_UNKNOWN"
                    if entry_status == "dead_letter"
                    else "REMINDER_CAPABILITY_EXPIRED"
                )
                audit.failed_at = now
                audit.delivery_updated_at = now
        session.delete(capability)
    return len(capabilities)


def _provider_message(result) -> ProviderMessage:
    if result.ok and result.message_id and result.provider in {"resend", "smtp"}:
        return ProviderMessage(
            provider=result.provider,
            provider_message_id=result.message_id,
            status="accepted",
            raw_response={"fallback_used": bool(result.fallback_used)},
        )
    error_code = result.error_code or "EMAIL_DELIVERY_FAILED"
    error_type = TransientCommunicationError if result.retryable else PermanentCommunicationError
    raise error_type("secure reminder email delivery failed", code=error_code)
