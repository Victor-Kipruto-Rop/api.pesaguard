"""Capped, state-driven lifecycle emails. The worker both plans and rechecks delivery."""
from __future__ import annotations

import hashlib
import hmac
import html
import os
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode, urlsplit

from sqlalchemy import and_, func
from sqlalchemy.orm import Session

from pesaguard_backend_pipeline.models import (
    OnboardingInformationRequest, OnboardingSubmission, OnboardingVerificationRequest,
    Organization, OrganizationMembership, UserAccount, UserSession,
)
from pesaguard_backend_pipeline.workspace_activation import workspace_has_confirmed_activation
from .application.notification_service import NotificationService
from .core.enums import CommunicationChannel, CommunicationPriority
from .core.exceptions import PermanentCommunicationError
from .core.interfaces import NotificationRequest
from .mailer import EmailEvent, _email_action_button, _layout
from .models import CommunicationNotification
from .providers.email import CentralizedTransactionalEmailProvider

PREFERENCE_KEY = "lifecycle_marketing_email"
UNSUBSCRIBE_PATH = "/auth/email/marketing/unsubscribe"


@dataclass(frozen=True)
class Rule:
    start: int
    stop: int
    heading: str
    copy: str
    button: str
    path: str
    marketing: bool = False


_RULES = {
    "draft_resume": Rule(3, 14, "Continue your PesaGuard setup",
        "Your progress is saved. Sign in to finish the remaining steps when you’re ready.",
        "Resume onboarding", "/onboarding"),
    "application_action": Rule(3, 21, "Your application still needs an update",
        "Sign in to see the outstanding requests and respond securely. Don’t send documents or credentials by email.",
        "View requested updates", "/onboarding/status"),
    "getting_started": Rule(7, 21, "Start with one reconciliation",
        "Try matching one batch of transactions against your ledger. Check your matching rules and review exceptions before relying on the results.",
        "Open reconciliation", "/reconciliation", True),
    "inactive_30": Rule(30, 45, "Ready to get back to PesaGuard?",
        "Sign in to check your reconciliation activity and pick up where you left off.",
        "Open dashboard", "/dashboard", True),
    "inactive_60": Rule(60, 75, "A final check-in from PesaGuard",
        "Your sign-in hasn’t been disabled because of inactivity. If you’d like to return, sign in to your workspace.",
        "Open dashboard", "/dashboard", True),
}
TEMPLATES = {f"lifecycle.{name}": name for name in _RULES}


def enabled() -> bool:
    return os.getenv("PESAGUARD_LIFECYCLE_REMINDERS_ENABLED", "").strip().lower() in {"1", "true", "yes"}


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _parse(value) -> datetime | None:
    try:
        return _utc(datetime.fromisoformat(value))
    except (TypeError, ValueError):
        return None


def _attributes(account) -> dict:
    return account.attributes if isinstance(account.attributes, dict) else {}


def preference(account) -> dict:
    value = _attributes(account).get(PREFERENCE_KEY)
    return value if isinstance(value, dict) else {}


def change_preference(account, consent: bool, now: datetime) -> None:
    if consent and subscribed(account):
        return
    account.attributes = {
        **_attributes(account), PREFERENCE_KEY: {
            "enabled": consent,
            "updated_at": _utc(now).isoformat(),
            "consent_id": uuid.uuid4().hex,
            "email": (account.email or "").strip().lower() if consent else None,
        },
    }


def subscribed(account) -> bool:
    state = preference(account)
    return (
        state.get("enabled") is True and _attributes(account).get("email_verified") is True
        and state.get("email") == (account.email or "").strip().lower()
        and isinstance(state.get("consent_id"), str) and len(state["consent_id"]) == 32
        and _parse(state.get("updated_at")) is not None
    )


def _secret() -> bytes:
    value = os.getenv("PESAGUARD_LIFECYCLE_UNSUBSCRIBE_KEY", "").encode()
    if len(value) < 32:
        return b""
    return hmac.digest(value, b"pesaguard-lifecycle-marketing-unsubscribe-v1", "sha256")


def unsubscribe_token(account) -> str:
    key = _secret()
    if not key or not subscribed(account):
        return ""
    return hmac.new(key, f"{account.tenant_id}\0{account.id}\0{preference(account)['consent_id']}".encode(), hashlib.sha256).hexdigest()


def unsubscribe_matches(account, token: str) -> bool:
    expected = unsubscribe_token(account)
    return bool(expected and re.fullmatch(r"[0-9a-f]{64}", token) and hmac.compare_digest(expected, token))


def _trusted_origin(variable: str, default: str) -> str:
    try:
        origin = urlsplit(os.getenv(variable, default).strip())
        if (
            origin.scheme != "https" or not origin.hostname or not origin.hostname.endswith(".pesaguard.co.ke")
            or origin.username is not None or origin.password is not None or origin.port not in (None, 443)
            or origin.path not in ("", "/") or origin.query or origin.fragment
        ):
            return ""
    except ValueError:
        return ""
    return f"https://{origin.hostname}"


def lifecycle_cta(path: str) -> str:
    origin = _trusted_origin("PESAGUARD_LIFECYCLE_APP_ORIGIN", "https://app.pesaguard.co.ke")
    if origin:
        return origin + path
    return "https://app.pesaguard.co.ke" + path


def unsubscribe_url(account) -> str:
    token = unsubscribe_token(account)
    if not token or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", account.id):
        return ""
    # Keep signed URLs on a trusted API host, including isolated staging.
    origin = _trusted_origin("PESAGUARD_LIFECYCLE_API_ORIGIN", "https://api.pesaguard.co.ke")
    return origin + UNSUBSCRIBE_PATH + "?" + urlencode({"account": account.id, "token": token}) if origin else ""


def _active_membership(session, account):
    # Match the dashboard authorization scope, not organization status alone.
    organizations = (
        session.query(Organization)
        .join(OrganizationMembership, and_(
            Organization.id == OrganizationMembership.organization_id,
            Organization.tenant_id == OrganizationMembership.tenant_id,
        ))
        .filter(OrganizationMembership.tenant_id == account.tenant_id,
                OrganizationMembership.user_id == account.id,
                OrganizationMembership.active.is_(True))
    )
    scoped_id = _attributes(account).get("organization_id")
    if isinstance(scoped_id, str) and scoped_id.strip():
        organization = organizations.filter(Organization.id == scoped_id.strip()).one_or_none()
    else:
        memberships = organizations.limit(2).all()
        organization = memberships[0] if len(memberships) == 1 else None
    return workspace_has_confirmed_activation(session, organization)


def _marketing_suppressed(session, account) -> bool:
    # Signed provider callbacks write these terminal delivery states. Do not
    # send another optional message to an address that bounced or complained.
    return session.query(CommunicationNotification.id).filter(
        CommunicationNotification.tenant_id == account.tenant_id,
        CommunicationNotification.correlation_id == account.id,
        CommunicationNotification.recipient == (account.email or "").strip().lower(),
        CommunicationNotification.status.in_(("bounced", "complained")),
    ).first() is not None


def _activity(session, account):
    return session.query(func.max(UserSession.last_activity_at)).filter_by(
        tenant_id=account.tenant_id, user_id=account.id,
    ).scalar()


def _context(session, account, name):
    attrs = _attributes(account)
    if account.status != "active" or attrs.get("email_verified") is not True:
        return None
    if name == "draft_resume":
        if attrs.get("onboarding_completed") or attrs.get("onboarding_current_step") in (None, "welcome", "complete"):
            return None
        organization = session.query(Organization).filter(
            Organization.tenant_id == account.tenant_id, Organization.owner_user_id == account.id,
            Organization.status == "draft",
        ).order_by(Organization.updated_at.desc()).first()
        if not organization:
            return None
        submission = session.query(OnboardingSubmission).filter_by(
            organization_id=organization.id, tenant_id=account.tenant_id,
        ).order_by(OnboardingSubmission.created_at.desc(), OnboardingSubmission.id.desc()).first()
        if submission and submission.application_status not in {"DRAFT", "IN_PROGRESS"}:
            return None
        settings = organization.settings if isinstance(organization.settings, dict) else {}
        state = settings.get("onboarding_state")
        saved = _parse(state.get("last_saved_at")) if isinstance(state, dict) else None
        recent = _activity(session, account)
        return (max(saved, _utc(recent)) if recent else saved, organization.id) if saved else None
    if name == "application_action":
        workspaces = session.query(Organization).filter_by(
            tenant_id=account.tenant_id, owner_user_id=account.id,
        )
        scoped_id = attrs.get("organization_id")
        if isinstance(scoped_id, str) and scoped_id.strip():
            workspaces = workspaces.filter(Organization.id == scoped_id.strip())
        organization = workspaces.order_by(Organization.updated_at.desc(), Organization.id.desc()).first()
        if organization is None:
            return None
        app = session.query(OnboardingSubmission).filter_by(
            tenant_id=account.tenant_id, organization_id=organization.id,
        ).order_by(OnboardingSubmission.created_at.desc(), OnboardingSubmission.id.desc()).first()
        if (
            app is None or app.requested_by_user_id != account.id
            or app.application_status != "ACTION_REQUIRED"
        ):
            return None
        candidates = []
        for model, statuses in ((OnboardingInformationRequest, ("open",)), (OnboardingVerificationRequest, ("REQUESTED", "REJECTED"))):
            query = session.query(model).filter_by(
                submission_id=app.id, tenant_id=app.tenant_id, organization_id=app.organization_id,
            )
            if model is OnboardingInformationRequest:
                query = query.filter(
                    model.status.in_(statuses), model.responsible_party.in_(("applicant", "business")),
                )
            latest = query.order_by(model.requested_at.desc(), model.id.desc()).first()
            if latest and latest.status in statuses:
                timestamp = latest.requested_at
                if model is OnboardingVerificationRequest and latest.status == "REJECTED" and latest.reviewed_at:
                    timestamp = latest.reviewed_at
                candidates.append((_utc(timestamp), latest.decision_id))
        if not candidates:
            return None
        start, decision = max(candidates)
        return (start, f"{app.id}:{decision}")
    if not subscribed(account) or _marketing_suppressed(session, account) or not _active_membership(session, account):
        return None
    activity = _activity(session, account)
    if not activity:
        return None
    activity = _utc(activity)
    consent = _parse(preference(account).get("updated_at"))
    if consent is None:
        return None
    if name == "getting_started":
        return (consent, "first")
    return (max(activity, consent), activity.isoformat())


def _eligible(session, account, name: str, now: datetime):
    context = _context(session, account, name)
    if context:
        start, episode = context
        rule = _RULES[name]
        if start + timedelta(days=rule.start) <= now < start + timedelta(days=rule.stop):
            return episode
    return None


def _enqueue(session, account, name: str, episode: str) -> bool:
    rule = _RULES[name]
    provider = CentralizedTransactionalEmailProvider()
    try:
        recipient = provider.validate_recipient(CommunicationChannel.EMAIL, account.email)
    except PermanentCommunicationError:
        return False
    key = hashlib.sha256(f"{account.tenant_id}\0{account.id}\0{name}\0{episode}".encode()).hexdigest()
    notice_id = f"lifecycle_{key[:40]}"
    if session.get(CommunicationNotification, notice_id):
        return False
    cta = lifecycle_cta(rule.path)
    unsub = unsubscribe_url(account) if rule.marketing else ""
    if rule.marketing and not unsub:
        return False
    keep = f"\n\nUnsubscribe from optional PesaGuard emails: {unsub}" if unsub else ""
    footer = f'<p><a href="{html.escape(unsub, quote=True)}">Unsubscribe from optional emails</a></p>' if unsub else ""
    text = f"{rule.copy}\n\n{rule.button}: {cta}{keep}"
    markup = _layout(rule.heading, f"<p>{html.escape(rule.copy)}</p>"
                     + _email_action_button(rule.button, cta) + footer, preheader=rule.copy,
                     eyebrow="Product tips" if rule.marketing else "Account reminder")
    variables = {
        "purpose": "LIFECYCLE_MARKETING" if rule.marketing else EmailEvent.ONBOARDING_SAVED_REMINDER.value,
        "subject": f"PesaGuard | {rule.heading}", "html": markup, "text": text,
        "lifecycle_episode": episode,
    }
    if unsub:
        variables["lifecycle_unsubscribe"] = unsub
    NotificationService(session, provider).enqueue(NotificationRequest(
        tenant_id=account.tenant_id, recipient=recipient, message=text,
        channel=CommunicationChannel.EMAIL, priority=CommunicationPriority.LOW,
        idempotency_key=f"lifecycle:{key}", notification_id=notice_id,
        template_id=f"lifecycle.{name}", variables=variables, correlation_id=account.id,
    ))
    return True


def enqueue_due_lifecycle_reminders(session: Session, *, now: datetime, after: str = "", limit: int = 200) -> tuple[int, str]:
    """Scan a bounded keyset page; the worker cycles back after the last page."""
    batch = session.query(UserAccount).filter(
        UserAccount.id > after, UserAccount.status == "active", UserAccount.email.isnot(None),
    ).order_by(UserAccount.id).limit(limit).all()
    count = 0
    for account in batch:
        if _attributes(account).get("email_verified") is not True:
            continue
        if session.query(CommunicationNotification.id).filter(
            CommunicationNotification.tenant_id == account.tenant_id,
            CommunicationNotification.correlation_id == account.id,
            CommunicationNotification.template_id.in_(TEMPLATES),
            CommunicationNotification.status.notin_(("cancelled", "expired", "failed")),
            CommunicationNotification.created_at > now - timedelta(days=7),
        ).first() is not None:
            continue
        for name in _RULES:
            episode = _eligible(session, account, name, now)
            if episode and _enqueue(session, account, name, episode):
                count += 1
                # Never queue multiple lifecycle messages for one recipient in a pass.
                break
    return count, batch[-1].id if len(batch) == limit else ""


def lifecycle_reminder_is_current(session: Session, notification, *, now: datetime) -> bool:
    name = TEMPLATES.get(notification.template_id)
    if name is None:
        return False
    account = session.query(UserAccount).filter_by(
        id=notification.correlation_id, tenant_id=notification.tenant_id,
    ).with_for_update().populate_existing().one_or_none()
    if not account or (account.email or "").strip().lower() != notification.recipient:
        return False
    metadata = notification.metadata_json or {}
    if not metadata.get("lifecycle_episode") or _eligible(session, account, name, now) != metadata["lifecycle_episode"]:
        return False
    return not _RULES[name].marketing or (
        bool(metadata.get("lifecycle_unsubscribe")) and unsubscribe_url(account) == metadata["lifecycle_unsubscribe"]
    )
