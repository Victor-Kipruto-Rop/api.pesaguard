"""Bounded, token-free reminders for pending team invitations."""
from __future__ import annotations

import hashlib
import html
import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import and_, func, select
from sqlalchemy.orm import Session

from pesaguard_backend_pipeline.models import Organization, OrganizationInvitation
from pesaguard_backend_pipeline.workspace_activation import confirmed_workspace_clause
from .application.notification_service import NotificationService
from .core.enums import CommunicationChannel, CommunicationPriority
from .core.exceptions import PermanentCommunicationError
from .core.interfaces import NotificationRequest
from .lifecycle import lifecycle_cta
from .mailer import EmailEvent, RenderedEmail, _email_action_button, _layout, _plain_label
from .models import CommunicationNotification
from .providers.email import CentralizedTransactionalEmailProvider

logger = logging.getLogger(__name__)

TEAM_INVITATION_REMINDER_TEMPLATE = "onboarding.team_invitation_reminder"
_REMINDER_DELAY = timedelta(hours=48)
_MINIMUM_TIME_TO_ACT = timedelta(hours=1)
_HARD_BATCH_LIMIT = 100
# This route requires the original secret. The database stores its digest only.
_INVITATION_PATH = "/accept-invite"


def _utc(value: datetime) -> datetime:
    # SQLite returns naive timestamps in tests; they are persisted as UTC.
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _last_sent_at(invitation: OrganizationInvitation) -> datetime:
    return _utc(invitation.last_sent_at or invitation.created_at)


def _eligible(now: datetime):
    return (
        OrganizationInvitation.invitation_type == "team",
        OrganizationInvitation.purpose == "TEAM_MEMBER",
        OrganizationInvitation.status == "pending",
        OrganizationInvitation.provider_status == "accepted",
        OrganizationInvitation.accepted_at.is_(None),
        OrganizationInvitation.revoked_at.is_(None),
        OrganizationInvitation.expires_at > now + _MINIMUM_TIME_TO_ACT,
        func.coalesce(OrganizationInvitation.last_sent_at, OrganizationInvitation.created_at) <= now - _REMINDER_DELAY,
    )


def _active_organization_join():
    return and_(
        Organization.id == OrganizationInvitation.organization_id,
        Organization.tenant_id == OrganizationInvitation.tenant_id,
        confirmed_workspace_clause(),
    )


def _render_reminder(workspace_name: str, invitation_url: str) -> RenderedEmail:
    name = _plain_label(workspace_name, limit=160) or "a PesaGuard workspace"
    heading = "Your workspace invitation is still open"
    instruction = (
        "Open the original PesaGuard invitation email for its secure link. "
        "If you copied the code, you can enter it on the invitation page. "
        "Sign in with the same email address that received this reminder."
    )
    help_text = (
        "If you can’t find the original invitation or it has expired, ask your workspace administrator for a new one. "
        "No action is needed if you weren’t expecting this invitation."
    )
    return RenderedEmail(
        subject="PesaGuard | Reminder: your workspace invitation is still open",
        text=(
            f"Your invitation to join {name} in PesaGuard is still open.\n\n{instruction}\n\n"
            f"Open invitation page: {invitation_url}\n\n{help_text}"
        ),
        html=_layout(
            heading,
            f"<p>Your invitation to join <strong>{html.escape(name, quote=True)}</strong> "
            f"in PesaGuard is still open.</p><p>{html.escape(instruction)}</p>"
            + _email_action_button("Open invitation page", invitation_url)
            + f"<p>{html.escape(help_text)}</p>",
            preheader="Use your original invitation to join your workspace.",
            eyebrow="Workspace invitation",
        ),
    )


def enqueue_due_team_invitation_reminders(
    session: Session, *, now: datetime | None = None, limit: int = 50,
) -> int:
    """Queue at most one reminder per invitation; caller owns commit/rollback."""
    invitation_url = lifecycle_cta(_INVITATION_PATH)
    if limit <= 0 or not invitation_url:
        return 0
    cutoff = _utc(now) if now is not None else datetime.now(timezone.utc)
    previously_enqueued = (
        select(CommunicationNotification.id)
        .where(
            CommunicationNotification.tenant_id == OrganizationInvitation.tenant_id,
            CommunicationNotification.template_id == TEAM_INVITATION_REMINDER_TEMPLATE,
            CommunicationNotification.correlation_id == OrganizationInvitation.id,
        )
        .correlate(OrganizationInvitation)
        .exists()
    )
    due = (
        session.query(OrganizationInvitation, Organization.name)
        .join(Organization, _active_organization_join())
        .filter(*_eligible(cutoff), ~previously_enqueued)
        .order_by(OrganizationInvitation.expires_at, OrganizationInvitation.id)
        .limit(min(limit, _HARD_BATCH_LIMIT))
        .with_for_update(of=OrganizationInvitation, skip_locked=True)
        .all()
    )
    provider = CentralizedTransactionalEmailProvider()
    service = NotificationService(session, provider)
    queued = 0
    for invitation, workspace_name in due:
        # Recheck after the lock. A concurrent worker may have committed its
        # outbox row after this SELECT's snapshot but before this row was locked.
        existing = session.query(CommunicationNotification.id).filter_by(
            tenant_id=invitation.tenant_id,
            correlation_id=invitation.id,
            template_id=TEAM_INVITATION_REMINDER_TEMPLATE,
        ).first()
        if existing is not None:
            continue
        try:
            recipient = provider.validate_recipient(CommunicationChannel.EMAIL, invitation.email)
        except PermanentCommunicationError:
            logger.warning("Skipping team reminder with invalid recipient (invitation_id=%s).", invitation.id)
            continue
        rendered = _render_reminder(workspace_name, invitation_url)
        digest = hashlib.sha256(f"{invitation.tenant_id}\0{invitation.id}".encode()).hexdigest()
        service.enqueue(NotificationRequest(
            tenant_id=invitation.tenant_id,
            recipient=recipient,
            message=rendered.text,
            channel=CommunicationChannel.EMAIL,
            priority=CommunicationPriority.NORMAL,
            notification_id=f"team_invite_remind_{digest[:40]}",
            idempotency_key=f"team-invitation-reminder:{digest}",
            template_id=TEAM_INVITATION_REMINDER_TEMPLATE,
            variables={
                "purpose": EmailEvent.TEAM_INVITE_SENT.value,
                "subject": rendered.subject,
                "text": rendered.text,
                "html": rendered.html,
                "organization_id": invitation.organization_id,
                "lifecycle_cta": invitation_url,
                "invitation_last_sent_at": _last_sent_at(invitation).isoformat(),
            },
            correlation_id=invitation.id,
        ))
        queued += 1
    return queued


def team_invitation_reminder_is_current(
    session: Session, notification: CommunicationNotification, *, now: datetime | None = None,
) -> bool:
    """Check right before transport; keep the row lock through dispatch and commit."""
    if (
        notification.template_id != TEAM_INVITATION_REMINDER_TEMPLATE
        or notification.channel != CommunicationChannel.EMAIL.value
        or not notification.correlation_id
    ):
        return False
    metadata = notification.metadata_json
    if not isinstance(metadata, dict) or not isinstance(metadata.get("organization_id"), str):
        return False
    invitation_url = lifecycle_cta(_INVITATION_PATH)
    if not invitation_url or metadata.get("lifecycle_cta") != invitation_url:
        return False
    lock_time = _utc(now) if now is not None else datetime.now(timezone.utc)
    invitation = (
        session.query(OrganizationInvitation)
        .join(Organization, _active_organization_join())
        .filter(
            OrganizationInvitation.id == notification.correlation_id,
            OrganizationInvitation.tenant_id == notification.tenant_id,
            OrganizationInvitation.organization_id == metadata["organization_id"],
            *_eligible(lock_time),
        )
        .with_for_update(of=OrganizationInvitation)
        .populate_existing()
        .one_or_none()
    )
    if invitation is None:
        return False
    # Lock acquisition may itself take time. Never start sending a stale email.
    checked_at = lock_time if now is not None else datetime.now(timezone.utc)
    return (
        _utc(invitation.expires_at) > checked_at + _MINIMUM_TIME_TO_ACT
        and _last_sent_at(invitation).isoformat() == metadata.get("invitation_last_sent_at")
        and invitation.email.strip().lower() == notification.recipient
    )
