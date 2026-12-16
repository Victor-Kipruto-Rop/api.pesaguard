"""Applicant-facing transactional email for committed onboarding transitions."""
from __future__ import annotations

import hashlib
import html
import logging
from dataclasses import dataclass

from sqlalchemy.orm import Session

from ..models import OnboardingSubmission, Organization, OrganizationMembership, UserAccount
from ..workspace_activation import workspace_has_staff_approval
from .application.notification_service import NotificationService
from .core.enums import CommunicationChannel, CommunicationPriority
from .core.exceptions import PermanentCommunicationError
from .core.interfaces import NotificationRequest
from .models import CommunicationNotification
from .mailer import (
    EmailEvent, RenderedEmail, _email_action_button, _layout, _plain_label, application_tracking_email_url,
)
from .providers.email import CentralizedTransactionalEmailProvider

logger = logging.getLogger(__name__)
WORKSPACE_ACTIVATED_TEMPLATE = "onboarding.workspace_activated"



@dataclass(frozen=True)
class _Update:
    heading: str
    message: str
    next_step: str
    action: str
    statuses: tuple[str, ...]


_UPDATES = {
    "application_under_review": _Update(
        "Your application is under review",
        "The PesaGuard team has started reviewing your organization and the documents you submitted.",
        "No action is needed right now. Check Application Status for updates. We’ll email you if we need more information.",
        "Track application progress",
        ("UNDER_REVIEW",),
    ),
    "application_approved": _Update(
        "Your application has been approved",
        "Your PesaGuard application has been approved. Your workspace is not yet active.",
        "Check Application Status while any remaining verification and workspace setup are completed. We’ll email you when you can open your dashboard.",
        "Check workspace status",
        ("APPROVED", "PROVISIONING"),
    ),
    "application_rejected": _Update(
        "A decision is available on your application",
        "Your organization’s application was not approved.",
        "Sign in to view the decision and see which next steps, if any, are available to you.",
        "View application decision",
        ("REJECTED",),
    ),
    "application_action_required": _Update(
        "We need more information",
        "The review team has requested updates to your PesaGuard application.",
        "Sign in to see the requested sections, update them, and submit your response. Don’t reply with documents or credentials.",
        "Review requested updates",
        ("ACTION_REQUIRED",),
    ),
    "application_further_verification_required": _Update(
        "We need additional verification",
        "The review team needs additional evidence before it can finish reviewing your application.",
        "Sign in to see the evidence requested and upload it in PesaGuard. Don’t email identity documents or account credentials.",
        "View verification requirements",
        ("ACTION_REQUIRED",),
    ),
    "further_verification_accepted": _Update(
        "Your additional verification was accepted",
        "The review team accepted your additional verification.",
        "Check Application Status for the next step. We’ll send a separate email when your workspace is active.",
        "Check application status",
        ("UNDER_REVIEW", "APPROVED", "PROVISIONING", "ACTION_REQUIRED"),
    ),
    "further_verification_not_accepted": _Update(
        "Your verification needs another update",
        "The review team could not accept the additional evidence.",
        "Sign in to check what still needs to be addressed and submit updated evidence securely.",
        "View verification feedback",
        ("ACTION_REQUIRED",),
    ),
    "application_withdrawn": _Update(
        "Your application was withdrawn",
        "We’ve recorded the withdrawal of your organization’s PesaGuard application.",
        "No further action is needed. You can sign in to see the withdrawal in your application history.",
        "View application status",
        ("WITHDRAWN",),
    ),
    "provisioning_failed": _Update(
        "Workspace activation needs more time",
        "Your workspace is not active yet. PesaGuard couldn’t finish setting it up.",
        "You don’t need to submit another application. Check Application Status for updates or contact support if you need help.",
        "Check workspace status",
        ("PROVISIONING_FAILED",),
    ),
}


def _render_application_update(
    update: _Update, *, workspace_name: str, reference: str,
) -> RenderedEmail:
    name = _plain_label(workspace_name, limit=160) or "Your organization"
    reference = _plain_label(reference, limit=64)
    portal_url = application_tracking_email_url(reference)
    safe_name = html.escape(name, quote=True)
    safe_reference = html.escape(reference, quote=True)
    safe_url = html.escape(portal_url, quote=True)
    subject = f"PesaGuard | {update.heading}"
    text = (
        f"{update.message}\n\nOrganization: {name}\nApplication reference: {reference}\n\n"
        f"What to do next\n{update.next_step}\n\n{update.action}: {portal_url}\n\n"
        "Need help? Contact support@pesaguard.co.ke."
    )
    markup = _layout(
        update.heading,
        f"<p>{html.escape(update.message)}</p>"
        f"<p><strong>Organization:</strong> {safe_name}<br>"
        f"<strong>Application reference:</strong> {safe_reference}</p>"
        f"<h2>What to do next</h2><p>{html.escape(update.next_step)}</p>"
        + _email_action_button(update.action, portal_url)
        + f'<p>If the button doesn’t open, <a href="{safe_url}">view your application in PesaGuard</a>.</p>'
        '<p>Need help? <a href="mailto:support@pesaguard.co.ke">Contact PesaGuard Support</a>.</p>',
        preheader=update.message,
        eyebrow="Application update",
    )
    return RenderedEmail(subject=subject, text=text, html=markup)


def _workspace_activation_matches(
    session: Session, organization: Organization, submission: OnboardingSubmission, user_id: str,
) -> bool:
    if (
        organization.status != "active"
        or organization.owner_user_id != user_id
        or submission.application_status != "ACTIVE"
        or submission.provisioning_status != "ACTIVE"
    ):
        return False
    scope = {"tenant_id": organization.tenant_id, "organization_id": organization.id}
    latest = session.query(OnboardingSubmission.id).filter_by(**scope).order_by(
        OnboardingSubmission.created_at.desc(), OnboardingSubmission.id.desc(),
    ).first()
    return (
        latest is not None and latest[0] == submission.id
        and workspace_has_staff_approval(session, organization, submission)
        and session.query(OrganizationMembership.id).filter_by(
            **scope, user_id=user_id, role="owner", active=True,
        ).first() is not None
    )


def _verified_recipient(account: UserAccount | None, provider: CentralizedTransactionalEmailProvider) -> str | None:
    if (
        account is None or account.status != "active"
        or not isinstance(account.attributes, dict) or account.attributes.get("email_verified") is not True
    ):
        return None
    try:
        return provider.validate_recipient(CommunicationChannel.EMAIL, account.email or "")
    except PermanentCommunicationError:
        return None


def workspace_activation_email_is_current(session: Session, notification: CommunicationNotification) -> bool:
    """Before provider delivery or retry, suppress an obsolete dashboard invitation."""
    if notification.template_id != WORKSPACE_ACTIVATED_TEMPLATE:
        return False
    submission = session.query(OnboardingSubmission).filter_by(
        id=notification.correlation_id, tenant_id=notification.tenant_id,
    ).first()
    if submission is None or notification.channel != CommunicationChannel.EMAIL.value:
        return False
    organization = session.query(Organization).filter_by(
        id=submission.organization_id, tenant_id=submission.tenant_id,
    ).first()
    if organization is None or not _workspace_activation_matches(
        session, organization, submission, submission.requested_by_user_id,
    ):
        return False
    owner = session.query(UserAccount).filter_by(
        id=submission.requested_by_user_id, tenant_id=submission.tenant_id,
    ).first()
    return _verified_recipient(owner, CentralizedTransactionalEmailProvider()) == notification.recipient


def enqueue_onboarding_event_email(
    session: Session,
    *,
    tenant_id: str,
    user_id: str,
    organization_id: str,
    application_reference: str,
    event_type: str,
    event_key: str,
) -> bool:
    """Write the notification and outbox row in the caller’s transaction."""
    update = _UPDATES.get(event_type)
    activation = event_type == "workspace_activated"
    if (not activation and update is None) or not event_key:
        return False

    submission = session.query(OnboardingSubmission).filter_by(
        tenant_id=tenant_id, organization_id=organization_id, application_reference=application_reference,
    ).first()
    organization = session.query(Organization).filter_by(id=organization_id, tenant_id=tenant_id).first()
    if submission is None or organization is None:
        return False

    if activation:
        if not _workspace_activation_matches(session, organization, submission, user_id):
            return False
    elif (
        update is None
        or submission.requested_by_user_id != user_id
        or submission.application_status not in update.statuses
    ):
        return False

    account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).first()
    provider = CentralizedTransactionalEmailProvider()
    recipient = _verified_recipient(account, provider)
    if not recipient:
        logger.warning("Onboarding email skipped: no verified recipient (event=%s, submission_id=%s).", event_type, submission.id)
        return False

    if activation:
        from .mailer import render_workspace_activated_email

        rendered = render_workspace_activated_email(
            workspace_name=organization.name,
        )
        purpose = EmailEvent.WORKSPACE_ACTIVATED.value
    else:
        assert update is not None
        rendered = _render_application_update(
            update, workspace_name=organization.name, reference=application_reference,
        )
        purpose = EmailEvent.ONBOARDING_APPLICATION_UPDATED.value
    digest = hashlib.sha256(f"{tenant_id}\0{event_type}\0{event_key}".encode("utf-8")).hexdigest()
    NotificationService(session, provider).enqueue(NotificationRequest(
        tenant_id=tenant_id,
        recipient=recipient,
        message=rendered.text,
        channel=CommunicationChannel.EMAIL,
        priority=CommunicationPriority.NORMAL,
        notification_id=f"onboard_event_email_{digest[:40]}",
        idempotency_key=f"onboarding-event:{digest}",
        template_id=WORKSPACE_ACTIVATED_TEMPLATE if activation else f"onboarding.{event_type}",
        variables={"purpose": purpose, "subject": rendered.subject, "text": rendered.text, "html": rendered.html},
        correlation_id=submission.id,
    ))
    return True


def enqueue_document_verification_email(
    session: Session, *, tenant_id: str, user_id: str, organization_id: str,
    review_id: str, status: str,
) -> bool:
    """Queue documents decision, including a verified draft with no application."""
    from .mailer import render_org_verification_status_email

    if status not in {"verified", "rejected"} or not review_id:
        return False
    account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id, status="active").first()
    organization = session.query(Organization).filter_by(
        id=organization_id, tenant_id=tenant_id, owner_user_id=user_id,
    ).first()
    if account is None or organization is None or not isinstance(account.attributes, dict):
        return False
    if account.attributes.get("email_verified") is not True:
        return False
    verification = account.attributes.get("organization_verification")
    decision = verification.get("review_decision") if isinstance(verification, dict) else None
    if not isinstance(decision, dict) or decision.get("review_id") != review_id or decision.get("status") != status:
        return False

    provider = CentralizedTransactionalEmailProvider()
    try:
        recipient = provider.validate_recipient(CommunicationChannel.EMAIL, account.email or "")
    except PermanentCommunicationError:
        logger.warning("Document verification email skipped: invalid recipient (review_id=%s).", review_id)
        return False
    rendered = render_org_verification_status_email(
        organization_name=organization.name, status=status,
    )
    digest = hashlib.sha256(f"{tenant_id}\0{organization_id}\0{review_id}".encode("utf-8")).hexdigest()
    NotificationService(session, provider).enqueue(NotificationRequest(
        tenant_id=tenant_id,
        recipient=recipient,
        message=rendered.text,
        channel=CommunicationChannel.EMAIL,
        priority=CommunicationPriority.NORMAL,
        notification_id=f"doc_review_email_{digest[:40]}",
        idempotency_key=f"org-verification/{organization.id}/{review_id}",
        template_id="onboarding.organization_verification",
        variables={
            "purpose": EmailEvent.ORG_VERIFICATION_STATUS.value,
            "subject": rendered.subject, "text": rendered.text, "html": rendered.html,
        },
        correlation_id=organization.id,
    ))
    return True
