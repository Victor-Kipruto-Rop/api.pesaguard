from __future__ import annotations

import html
import hashlib
import logging
import os
import re
from collections.abc import Callable
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from threading import Lock
from typing import TYPE_CHECKING, Literal, TypedDict
from urllib.parse import parse_qsl, urlencode, urlsplit
from zoneinfo import ZoneInfo

from .core.enums import CommunicationChannel
from .core.exceptions import CommunicationError
from .core.interfaces import NotificationRequest
from .providers.factory import build_resend_email_provider, build_smtp_email_provider
from .urls import app_url, is_url_for, public_url

if TYPE_CHECKING:
    from pesaguard_backend_pipeline.email_branding import render_branded_email
else:
    try:
        from ..email_branding import render_branded_email
    except ImportError:
        from email_branding import render_branded_email

logger = logging.getLogger("pesaguard.communications.mailer")


def delivery_recipient(to: str) -> str:
    override = os.getenv("PESAGUARD_EMAIL_RECIPIENT_OVERRIDE", "").strip().lower()
    return override or str(to).strip().lower()


class EmailEvent(str, Enum):
    EMAIL_VERIFY = "EMAIL_VERIFY"
    RESEND_OTP = "RESEND_OTP"
    REQUEST_TRACKING_OTP = "REQUEST_TRACKING_OTP"
    SESSION_STEP_UP_OTP = "SESSION_STEP_UP_OTP"
    PASSWORD_RESET_OTP = "PASSWORD_RESET_OTP"
    LOGIN_2FA_OTP = "LOGIN_2FA_OTP"
    FIRST_TIME_EMAIL_VERIFIED = "FIRST_TIME_EMAIL_VERIFIED"
    ONBOARDING_COMPLETED = "ONBOARDING_COMPLETED"
    NEW_LOGIN_DETECTED = "NEW_LOGIN_DETECTED"
    PASSWORD_CHANGED = "PASSWORD_CHANGED"
    CREDENTIALS_CHANGED = "CREDENTIALS_CHANGED"
    EXCESS_OTP_ATTEMPTS = "EXCESS_OTP_ATTEMPTS"
    ORG_VERIFICATION_STATUS = "ORG_VERIFICATION_STATUS"
    TEAM_INVITE_SENT = "TEAM_INVITE_SENT"
    RECONCILIATION_MISMATCH = "RECONCILIATION_MISMATCH"
    RECONCILIATION_REPORT = "RECONCILIATION_REPORT"
    WEBHOOK_FAILURE = "WEBHOOK_FAILURE"
    BILLING_EVENT = "BILLING_EVENT"
    SYSTEM_ALERT = "SYSTEM_ALERT"
    ONBOARDING_SAVED_REMINDER = "ONBOARDING_SAVED_REMINDER"
    ONBOARDING_APPLICATION_SUBMITTED = "ONBOARDING_APPLICATION_SUBMITTED"
    WORKSPACE_ACTIVATED = "WORKSPACE_ACTIVATED"
    ACCESS_UPDATED = "ACCESS_UPDATED"
    MPESA_SOURCE_ALERT = "MPESA_SOURCE_ALERT"
    RECONCILIATION_DIGEST = "RECONCILIATION_DIGEST"


class EmailTemplateKey(str, Enum):
    VERIFICATION_CODE = "verification_code"
    WELCOME = "welcome"
    PASSWORD_RESET = "password_reset"
    PASSWORD_CHANGED = "password_changed"
    SECURITY_ALERT = "security_alert"
    ONBOARDING_SAVED_REMINDER = "onboarding_saved_reminder"
    VERIFICATION_STATUS = "verification_status"
    WORKSPACE_ACTIVATED = "workspace_activated"
    TEAM_INVITE = "team_invite"
    ACCESS_UPDATED = "access_updated"
    MPESA_SOURCE_ALERT = "mpesa_source_alert"
    RECONCILIATION_DIGEST = "reconciliation_digest"


class VerificationCodeEmail(TypedDict):
    template: Literal["verification_code"]
    to: str
    code: str
    expires_in_minutes: int
    user_id: str
    otp_window_id: str


class WelcomeEmail(TypedDict):
    template: Literal["welcome"]
    to: str
    user_id: str
    display_name: str
    dashboard_url: str


class PasswordResetLinkEmail(TypedDict):
    template: Literal["password_reset"]
    method: Literal["link"]
    to: str
    reset_url: str
    user_id: str
    reset_id: str
    expires_in_minutes: int


class PasswordResetCodeEmail(TypedDict):
    template: Literal["password_reset"]
    method: Literal["code"]
    to: str
    code: str
    user_id: str
    otp_window_id: str
    expires_in_minutes: int


class PasswordChangedEmail(TypedDict):
    template: Literal["password_changed"]
    to: str
    user_id: str
    event_id: str


class SecurityAlertEmail(TypedDict):
    template: Literal["security_alert"]
    to: str
    user_id: str
    event_id: str
    alert_type: Literal["new_sign_in", "security_event"]


class OnboardingSavedReminderEmail(TypedDict):
    template: Literal["onboarding_saved_reminder"]
    to: str
    user_id: str
    event_id: str
    workspace_name: str
    dashboard_url: str


class VerificationStatusEmail(TypedDict):
    template: Literal["verification_status"]
    to: str
    organization_id: str
    event_id: str
    organization_name: str
    status: Literal["VERIFIED", "REJECTED", "NEEDS_ATTENTION"]
    dashboard_url: str


class WorkspaceActivatedEmail(TypedDict):
    template: Literal["workspace_activated"]
    to: str
    user_id: str
    event_id: str
    workspace_name: str
    dashboard_url: str


class _TeamInviteEmailRequired(TypedDict):
    template: Literal["team_invite"]
    to: str
    invitation_id: str
    organization_id: str
    workspace_name: str
    invited_by: str
    role: str
    invite_url: str
    expires_in_days: int


class TeamInviteEmail(_TeamInviteEmailRequired, total=False):
    invitee_name: str


class AccessUpdatedEmail(TypedDict):
    template: Literal["access_updated"]
    to: str
    organization_id: str
    event_id: str
    user_id: str
    workspace_name: str
    change: Literal["role_changed", "access_revoked"]
    previous_role: str | None
    new_role: str | None


class MpesaSourceAlertEmail(TypedDict):
    template: Literal["mpesa_source_alert"]
    to: str
    tenant_id: str
    event_id: str
    workspace_name: str
    source_type: Literal["Paybill", "Buy Goods Till"]
    issue: Literal["credentials", "sync", "callback"]
    dashboard_url: str


class ReconciliationDigestEmail(TypedDict):
    template: Literal["reconciliation_digest"]
    to: str
    tenant_id: str
    event_id: str
    workspace_name: str
    period_label: str
    matched_count: int
    unmatched_count: int
    exception_count: int
    dashboard_url: str


EmailTemplatePayload = (
    VerificationCodeEmail
    | WelcomeEmail
    | PasswordResetLinkEmail
    | PasswordResetCodeEmail
    | PasswordChangedEmail
    | SecurityAlertEmail
    | OnboardingSavedReminderEmail
    | VerificationStatusEmail
    | WorkspaceActivatedEmail
    | TeamInviteEmail
    | AccessUpdatedEmail
    | MpesaSourceAlertEmail
    | ReconciliationDigestEmail
)


@dataclass(frozen=True)
class EmailTemplateDefinition:
    category: str
    required_field_variants: tuple[frozenset[str], ...]


EMAIL_TEMPLATE_REGISTRY: dict[EmailTemplateKey, EmailTemplateDefinition] = {
    EmailTemplateKey.VERIFICATION_CODE: EmailTemplateDefinition(
        "Email Verification",
        (frozenset({"template", "to", "code", "expires_in_minutes", "user_id", "otp_window_id"}),),
    ),
    EmailTemplateKey.WELCOME: EmailTemplateDefinition(
        "Welcome to PesaGuard",
        (frozenset({"template", "to", "user_id", "display_name", "dashboard_url"}),),
    ),
    EmailTemplateKey.PASSWORD_RESET: EmailTemplateDefinition(
        "Password Reset",
        (
            frozenset({"template", "method", "to", "reset_url", "user_id", "reset_id", "expires_in_minutes"}),
            frozenset({"template", "method", "to", "code", "user_id", "otp_window_id", "expires_in_minutes"}),
        ),
    ),
    EmailTemplateKey.PASSWORD_CHANGED: EmailTemplateDefinition(
        "Password Changed",
        (frozenset({"template", "to", "user_id", "event_id"}),),
    ),
    EmailTemplateKey.SECURITY_ALERT: EmailTemplateDefinition(
        "Security Alert",
        (frozenset({"template", "to", "user_id", "event_id", "alert_type"}),),
    ),
    EmailTemplateKey.ONBOARDING_SAVED_REMINDER: EmailTemplateDefinition(
        "Onboarding Reminder",
        (frozenset({"template", "to", "user_id", "event_id", "workspace_name", "dashboard_url"}),),
    ),
    EmailTemplateKey.VERIFICATION_STATUS: EmailTemplateDefinition(
        "Organization Verification",
        (frozenset({"template", "to", "organization_id", "event_id", "organization_name", "status", "dashboard_url"}),),
    ),
    EmailTemplateKey.WORKSPACE_ACTIVATED: EmailTemplateDefinition(
        "Workspace Activated",
        (frozenset({"template", "to", "user_id", "event_id", "workspace_name", "dashboard_url"}),),
    ),
    EmailTemplateKey.TEAM_INVITE: EmailTemplateDefinition(
        "Team Invitation",
        (frozenset({"template", "to", "invitation_id", "organization_id", "workspace_name", "invited_by", "role", "invite_url", "expires_in_days"}),),
    ),
    EmailTemplateKey.ACCESS_UPDATED: EmailTemplateDefinition(
        "Workspace Access",
        (frozenset({"template", "to", "organization_id", "event_id", "user_id", "workspace_name", "change", "previous_role", "new_role"}),),
    ),
    EmailTemplateKey.MPESA_SOURCE_ALERT: EmailTemplateDefinition(
        "M-Pesa Source",
        (frozenset({"template", "to", "tenant_id", "event_id", "workspace_name", "source_type", "issue", "dashboard_url"}),),
    ),
    EmailTemplateKey.RECONCILIATION_DIGEST: EmailTemplateDefinition(
        "Reconciliation Summary",
        (frozenset({"template", "to", "tenant_id", "event_id", "workspace_name", "period_label", "matched_count", "unmatched_count", "exception_count", "dashboard_url"}),),
    ),
}


DEFAULT_SENDERS = {
    "otp": (
        "RESEND_FROM_OTP",
        "RESEND_OTP_FROM_EMAIL",
        "PesaGuard Verification <otp@pesaguard.co.ke>",
    ),
    "welcome": (
        "RESEND_FROM_WELCOME",
        "RESEND_WELCOME_FROM_EMAIL",
        "PesaGuard Welcome <welcome@pesaguard.co.ke>",
    ),
    "security": (
        "RESEND_FROM_SECURITY",
        "RESEND_SECURITY_FROM_EMAIL",
        "PesaGuard Security <security@pesaguard.co.ke>",
    ),
    "onboarding": (
        "RESEND_FROM_ONBOARDING",
        "RESEND_ONBOARDING_FROM_EMAIL",
        "PesaGuard Compliance <onboarding@pesaguard.co.ke>",
    ),
    "alerts": (
        "RESEND_FROM_ALERTS",
        "RESEND_ALERTS_FROM_EMAIL",
        "PesaGuard Alerts <alerts@pesaguard.co.ke>",
    ),
    "billing": (
        "RESEND_FROM_BILLING",
        "RESEND_BILLING_FROM_EMAIL",
        "PesaGuard Billing <billing@pesaguard.co.ke>",
    ),
    "support": (
        "RESEND_FROM_SUPPORT",
        "RESEND_SUPPORT_FROM_EMAIL",
        "PesaGuard Support <support@pesaguard.co.ke>",
    ),
}
DEFAULT_REPLY_TO = "support@pesaguard.co.ke"
_AUTH_DELIVERY_EVENTS = {
    EmailEvent.EMAIL_VERIFY.value,
    EmailEvent.RESEND_OTP.value,
    EmailEvent.SESSION_STEP_UP_OTP.value,
    EmailEvent.PASSWORD_RESET_OTP.value,
    EmailEvent.LOGIN_2FA_OTP.value,
    EmailEvent.REQUEST_TRACKING_OTP.value,
    EmailEvent.NEW_LOGIN_DETECTED.value,
    EmailEvent.PASSWORD_CHANGED.value,
    EmailEvent.CREDENTIALS_CHANGED.value,
    "password_reset_link",
    "verification_otp",
    "verification_otp_resend",
}
_LAST_AUTH_DELIVERY_ERRORS: dict[str, dict[str, object] | None] = {
    "resend": None,
    "smtp": None,
}
_AUTH_DELIVERY_ERRORS_LOCK = Lock()

_EVENT_SENDER_TYPES = {
    EmailEvent.EMAIL_VERIFY.value: "otp",
    EmailEvent.RESEND_OTP.value: "otp",
    EmailEvent.SESSION_STEP_UP_OTP.value: "otp",
    EmailEvent.PASSWORD_RESET_OTP.value: "otp",
    EmailEvent.LOGIN_2FA_OTP.value: "otp",
    EmailEvent.REQUEST_TRACKING_OTP.value: "otp",
    EmailEvent.FIRST_TIME_EMAIL_VERIFIED.value: "welcome",
    EmailEvent.ONBOARDING_COMPLETED.value: "welcome",
    EmailEvent.NEW_LOGIN_DETECTED.value: "security",
    EmailEvent.PASSWORD_CHANGED.value: "security",
    "password_reset_link": "security",
    EmailEvent.CREDENTIALS_CHANGED.value: "security",
    EmailEvent.EXCESS_OTP_ATTEMPTS.value: "security",
    EmailEvent.ORG_VERIFICATION_STATUS.value: "onboarding",
    EmailEvent.TEAM_INVITE_SENT.value: "onboarding",
    EmailEvent.ONBOARDING_APPLICATION_SUBMITTED.value: "onboarding",
    EmailEvent.ONBOARDING_SAVED_REMINDER.value: "onboarding",
    EmailEvent.WORKSPACE_ACTIVATED.value: "welcome",
    EmailEvent.ACCESS_UPDATED.value: "security",
    EmailEvent.MPESA_SOURCE_ALERT.value: "alerts",
    EmailEvent.RECONCILIATION_DIGEST.value: "alerts",
    EmailEvent.RECONCILIATION_MISMATCH.value: "alerts",
    EmailEvent.RECONCILIATION_REPORT.value: "alerts",
    EmailEvent.WEBHOOK_FAILURE.value: "alerts",
    EmailEvent.BILLING_EVENT.value: "billing",
    EmailEvent.SYSTEM_ALERT.value: "alerts",
    "verification_otp": "otp",
    "verification_otp_resend": "otp",
    "session_step_up_otp": "otp",
    "password_reset_otp": "otp",
    "login_security_otp": "otp",
    "welcome_onboarding": "welcome",
    "new_login_detected": "security",
    "password_changed": "security",
    "credentials_changed": "security",
    "excess_otp_attempts": "security",
    "org_verification_status": "onboarding",
    "team_invite_sent": "onboarding",
    "reconciliation_mismatch": "alerts",
    "reconciliation_report": "alerts",
    "system_alert": "alerts",
    "discrepancy_alert": "alerts",
    "webhook_failure": "alerts",
    "billing_event": "billing",
}


def reply_to_address() -> str:
    return DEFAULT_REPLY_TO


@dataclass(frozen=True)
class MailResult:
    ok: bool
    message_id: str | None = None
    error_code: str | None = None
    retryable: bool = False
    error_reason: str | None = None
    provider: str = "unknown"
    fallback_used: bool = False


@dataclass(frozen=True)
class RenderedEmail:
    subject: str
    text: str
    html: str


def mask_recipient(email: str) -> str:
    local, separator, domain = email.partition("@")
    if not separator:
        return "unknown"
    visible = f"{local[:2]}***{local[-1:]}" if len(local) > 3 else f"{local[:1]}***"
    return f"{visible}@{domain}"


def last_auth_delivery_errors() -> dict[str, dict[str, object] | None]:
    """Return sanitized last provider failures for authentication emails."""
    with _AUTH_DELIVERY_ERRORS_LOCK:
        return {
            provider: dict(record) if record is not None else None
            for provider, record in _LAST_AUTH_DELIVERY_ERRORS.items()
        }


def sender_address(template_type: str | EmailEvent = "system") -> str:
    event_name = template_type.value if isinstance(template_type, EmailEvent) else str(template_type)
    sender_type = _EVENT_SENDER_TYPES.get(event_name) or _EVENT_SENDER_TYPES.get(event_name.lower()) or "support"
    primary_variable, legacy_variable, default = DEFAULT_SENDERS[sender_type]
    primary = os.getenv(primary_variable, "").strip()
    legacy = os.getenv(legacy_variable, "").strip()
    if primary and legacy:
        primary_named = "<" in primary
        legacy_named = "<" in legacy
        if legacy_named and (not primary_named or primary.startswith("PesaGuard <")):
            return legacy
        if primary_named:
            return primary
        return legacy
    return legacy or primary or default


def _layout(
    title: str,
    body: str,
    *,
    preheader: str = "A secure update for your PesaGuard account.",
    eyebrow: str = "PesaGuard update",
    footer_links: tuple[tuple[str, str], ...] = (),
) -> str:
    return render_branded_email(
        title,
        preheader,
        body,
        eyebrow=eyebrow,
        footer_links=footer_links,
    )


def _safe_workspace_url(dashboard_url: str, *, fallback_path: str | None = None) -> str:
    """Keep email actions on a configured application route without leaking URL parameters."""
    allowed_paths = {
        "/dashboard",
        "/onboarding",
        "/onboarding/organization",
        "/onboarding/documents",
        "/onboarding/mpesa",
        "/onboarding/review",
        "/onboarding/status",
        "/onboarding/complete",
        "/reconciliation",
        "/integrations",
        "/security",
        "/security-settings",
        "/active-sessions",
        "/team-members",
        "/reports",
    }
    if not is_url_for("app", dashboard_url):
        if fallback_path is None:
            raise ValueError("Workspace email URL must be a configured PesaGuard application route.")
        return app_url(fallback_path if fallback_path in allowed_paths else "/onboarding")
    parsed = urlsplit(dashboard_url.strip())
    path = parsed.path.rstrip("/") or "/"
    if path == "/":
        path = fallback_path if fallback_path in allowed_paths else "/onboarding"
    if path == "/workspace":
        path = "/dashboard"
    if path not in allowed_paths:
        return app_url(fallback_path if fallback_path in allowed_paths else "/onboarding")
    return app_url(path)


def _account_security_url() -> str:
    """Build a fixed sign-in handoff to the registered account-security page."""
    origin = app_url("/dashboard").removesuffix("/dashboard")
    return f"{origin}/login?{urlencode({'next': '/security'})}"


def _email_action_button(label: str, url: str) -> str:
    safe_label = html.escape(label, quote=True)
    safe_url = html.escape(url, quote=True)
    return (
        '<table role="presentation" cellspacing="0" cellpadding="0" border="0" '
        'style="border-collapse:collapse;"><tr><td align="center" bgcolor="#145c3d" '
        'style="background-color:#145c3d;border-radius:7px;">'
        f'<a href="{safe_url}" style="display:inline-block;padding:13px 20px;color:#ffffff;'
        'font-family:Arial,Helvetica,sans-serif;font-size:14px;font-weight:700;'
        f'text-decoration:none;">{safe_label}</a></td></tr></table>'
    )


def _safe_policy_url(value: str) -> str:
    try:
        parsed = urlsplit(value.strip())
    except (AttributeError, ValueError):
        raise ValueError("Application agreement URL is invalid.") from None
    if (
        not is_url_for("public", value, allow_query=False, allow_fragment=False)
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or len(value) > 2048
        or parsed.path not in {"/privacy", "/terms"}
    ):
        raise ValueError("Application agreement URL is invalid.")
    return value.strip()


def render_application_submission_confirmation(
    *,
    user_name: str,
    organization_name: str,
    application_reference: str,
    submitted_at: datetime,
    application_status: str,
    mpesa_accounts: list[dict[str, object]],
    tracking_url: str,
    privacy_url: str,
    terms_url: str,
    is_resubmission: bool = False,
) -> RenderedEmail:
    user_name = _plain_label(user_name, limit=120) or "there"
    organization_name = _plain_label(organization_name, limit=200)
    application_reference = _plain_label(application_reference, limit=40)
    status_label = {
        "submitted": "Submitted",
    }.get(application_status.strip().lower())
    if not organization_name or not application_reference or status_label is None:
        raise ValueError("Application confirmation data is incomplete.")
    if not isinstance(submitted_at, datetime):
        raise ValueError("Application submission date is invalid.")
    if submitted_at.tzinfo is None:
        submitted_at = submitted_at.replace(tzinfo=UTC)
    submission_date = submitted_at.astimezone(
        ZoneInfo("Africa/Nairobi"),
    ).strftime("%d %B %Y")

    tracking_url = _safe_workspace_url(tracking_url)
    if urlsplit(tracking_url).path != "/onboarding/status":
        raise ValueError("Application tracking route is invalid.")
    privacy_url = _safe_policy_url(privacy_url)
    terms_url = _safe_policy_url(terms_url)

    channel_names = {
        "paybill": "Paybill",
        "buy_goods": "Buy Goods Till",
    }
    environment_names = {
        "sandbox": "Sandbox",
        "production": "Production",
    }
    connection_names = {
        "connected": "Connected",
        "pending": "Pending verification",
        "failed": "Not connected",
        "unknown": "Status not yet confirmed",
    }
    mpesa_lines: list[str] = []
    for account in mpesa_accounts:
        if not isinstance(account, dict):
            continue
        channel = channel_names.get(str(account.get("channel") or "").lower())
        environment = environment_names.get(str(account.get("environment") or "").lower())
        connection = connection_names.get(str(account.get("connection_status") or "").lower())
        if channel and environment and connection:
            mpesa_lines.append(f"{channel} - {environment}: {connection}")

    is_configured = bool(mpesa_lines)
    subject = (
        "PesaGuard | Your updated organization application has been received"
        if is_resubmission
        else "PesaGuard | Your organization application has been received"
    )
    heading = (
        "Your updated application has been submitted successfully!"
        if is_resubmission
        else "Your application has been submitted successfully!"
    )
    organization_safe = html.escape(organization_name, quote=True)
    user_safe = html.escape(user_name, quote=True)
    reference_safe = html.escape(application_reference, quote=True)
    date_safe = html.escape(submission_date, quote=True)
    status_safe = html.escape(status_label, quote=True)
    tracking_safe = html.escape(tracking_url, quote=True)

    rows = (
        ("Organization", organization_safe),
        ("Application reference", reference_safe),
        ("Submission date", date_safe),
        ("Current status", status_safe),
    )
    detail_rows = "".join(
        '<tr><td style="padding:11px 14px;color:#52635a;font-size:13px;line-height:1.5;'
        'border-bottom:1px solid #e6eee9;">'
        f"{label}</td><td align=\"right\" style=\"padding:11px 14px;color:#173a2a;"
        f'font-size:13px;line-height:1.5;font-weight:700;word-break:break-word;'
        f'border-bottom:1px solid #e6eee9;">{value}</td></tr>'
        for label, value in rows
    )
    mpesa_text = (
        "\n".join(mpesa_lines)
        if is_configured
        else "You have not configured your M-Pesa integration yet. You can complete this step after your PesaGuard workspace is activated."
    )
    mpesa_html = (
        "<ul style=\"margin:8px 0 0;padding-left:20px;\">"
        + "".join(f"<li>{html.escape(line, quote=True)}</li>" for line in mpesa_lines)
        + "</ul>"
        if is_configured
        else "<p>You have not configured your M-Pesa integration yet. You can complete this step after your PesaGuard workspace is activated.</p>"
    )
    steps = (
        ("1", "Organization verification", "Our team reviews your organization information and submitted documents."),
        ("2", "Application review", "We assess your application and may contact you if additional information is required."),
        ("3", "Workspace preparation", "After the required approvals, we prepare your organization's workspace and notify you when it is ready."),
    )
    next_steps_html = "".join(
        '<tr><td width="38" valign="top" style="padding:12px 0;width:38px;">'
        f'<span style="display:inline-block;width:28px;height:28px;border-radius:50%;'
        f'background-color:#e4f5eb;color:#145c3d;text-align:center;line-height:28px;font-weight:700;">{number}</span>'
        '</td><td valign="top" style="padding:12px 0;color:#40584b;font-size:14px;line-height:1.6;">'
        f'<strong style="color:#173a2a;">{html.escape(title, quote=True)}</strong><br>'
        f"{html.escape(description, quote=True)}</td></tr>"
        for number, title, description in steps
    )
    markup = _layout(
        heading,
        f'<p style="margin:0 0 14px;">Hello {user_safe},</p>'
        '<p style="margin:0 0 14px;">Thank you for choosing PesaGuard. We have successfully received '
        f"your organization's onboarding application for <strong>{organization_safe}</strong>.</p>"
        '<p style="margin:0 0 22px;">Our team will review the information and documents submitted. '
        "You can follow your application's progress at any time using the button below.</p>"
        '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" '
        'style="width:100%;border:1px solid #e1e9e4;border-radius:10px;border-collapse:separate;'
        'border-spacing:0;background-color:#f8fbf9;">'
        f"{detail_rows}"
        '<tr><td style="padding:11px 14px;color:#52635a;font-size:13px;line-height:1.5;">'
        'M-Pesa configuration</td><td align="right" style="padding:11px 14px;color:#173a2a;'
        'font-size:13px;line-height:1.5;font-weight:700;">'
        f"{'Configured' if is_configured else 'Not configured'}</td></tr></table>"
        '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" '
        'style="width:100%;"><tr><td align="center" style="padding:26px 0;">'
        '<table role="presentation" cellspacing="0" cellpadding="0" border="0" '
        'style="width:100%;max-width:320px;"><tr><td align="center" bgcolor="#145c3d" '
        'style="background-color:#145c3d;border-radius:8px;">'
        f'<a href="{tracking_safe}" aria-label="Track application progress for {reference_safe}" '
        'style="display:block;padding:15px 20px;color:#ffffff;font-family:Arial,Helvetica,sans-serif;'
        'font-size:15px;line-height:20px;font-weight:700;text-decoration:none;">'
        "Track Application Progress</a></td></tr></table></td></tr></table>"
        '<h2 style="margin:8px 0 4px;color:#173a2a;font-size:18px;line-height:1.4;">What happens next?</h2>'
        '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" '
        f'style="width:100%;border-collapse:collapse;">{next_steps_html}</table>'
        '<h2 style="margin:22px 0 6px;color:#173a2a;font-size:16px;line-height:1.4;">M-Pesa configuration</h2>'
        f"{mpesa_html}"
        '<h2 style="margin:22px 0 6px;color:#173a2a;font-size:16px;line-height:1.4;">Need assistance?</h2>'
        '<p style="margin:0;">If you have questions about your application, our support team is available to assist you at '
        '<a href="mailto:support@pesaguard.co.ke" style="color:#145c3d;font-weight:700;">support@pesaguard.co.ke</a>.</p>'
        '<p style="margin:14px 0 0;">You do not need to submit another application. Return to your tracking page '
        "whenever you need an update.</p>",
        preheader="Your onboarding application was successfully submitted. Track its progress and receive updates from PesaGuard.",
        eyebrow="Application received",
        footer_links=(
            ("PesaGuard website", public_url("/")),
            ("Privacy Policy", privacy_url),
            ("Terms of Service", terms_url),
        ),
    )
    text = (
        f"Hello {user_name},\n\n{heading}\n\nThank you for choosing PesaGuard. We have successfully received "
        f"your organization's onboarding application for {organization_name}.\n\n"
        "Our team will review the information and documents submitted. You can follow your application's "
        f"progress using this secure tracking link:\nTrack Application Progress: {tracking_url}\n\n"
        f"Organization: {organization_name}\n"
        f"Application reference: {application_reference}\n"
        f"Submission date: {submission_date}\n"
        f"Current status: {status_label}\n"
        f"M-Pesa configuration: {'Configured' if is_configured else 'Not configured'}\n"
        f"{mpesa_text}\n\nWhat happens next?\n"
        "1. Organization verification: Our team reviews your organization information and submitted documents.\n"
        "2. Application review: We assess your application and may contact you if additional information is required.\n"
        "3. Workspace preparation: After the required approvals, we prepare your organization's workspace and notify you when it is ready.\n\n"
        "Need assistance? Contact support@pesaguard.co.ke.\n"
        f"Website: {public_url('/')}\n"
        f"Privacy Policy: {privacy_url}\n"
        f"Terms of Service: {terms_url}\n\n"
        "You do not need to submit another application. Return to your tracking page whenever you need an update."
    )
    return RenderedEmail(subject=subject, text=text, html=markup)


def _safe_one_time_url(value: str, *, path: str) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = urlsplit(value.strip())
        query = parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True)
    except ValueError:
        return None
    if (
        not is_url_for("app", value, allow_fragment=False)
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path != path
        or parsed.fragment
        or len(query) != 1
        or query[0][0] != "token"
        or not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", query[0][1])
    ):
        return None
    return app_url(path, query={"token": query[0][1]})


def _with_standard_email_footer(text: str) -> str:
    current_year = datetime.now(UTC).year
    if (
        "This is an automated notification from PesaGuard." in text
        and f"© {current_year} PesaGuard. All rights reserved." in text
    ):
        return text
    additions = (
        "Questions? Contact support@pesaguard.co.ke.",
        "PesaGuard will never ask you to share your password or verification code by email. "
        "Ignore messages you did not request.",
        "This is an automated notification from PesaGuard.",
        "PesaGuard",
        "M-Pesa Reconciliation and Data Intelligence Infrastructure",
        f"Support: {public_url('/support')}",
        f"Website: {public_url('/')}",
        f"© {current_year} PesaGuard. All rights reserved.",
    )
    footer = [line for line in additions if line not in text]
    return text if not footer else f"{text.rstrip()}\n\n" + "\n".join(footer)


def _plain_label(value: object, *, limit: int = 200) -> str:
    return " ".join(str(value if value is not None else "").split())[:limit]


def _send(
    *,
    to: str,
    subject: str,
    text: str,
    markup: str,
    purpose: str | EmailEvent,
    idempotency_key: str,
    from_email: str | None = None,
    reply_to: str | None = None,
    headers: dict[str, str] | None = None,
    tags: list[dict[str, str]] | None = None,
    correlation_id: str | None = None,
    provider_send: Callable | None = None,
) -> MailResult:
    to = delivery_recipient(to)
    sender = from_email or sender_address(purpose)
    purpose_name = purpose.value if isinstance(purpose, EmailEvent) else str(purpose)
    reply_to = DEFAULT_REPLY_TO
    subject = re.sub(r"[\r\n]+", " ", subject).strip()[:200]
    text = _with_standard_email_footer(text)
    if not isinstance(idempotency_key, str) or not 1 <= len(idempotency_key) <= 256:
        return MailResult(
            False,
            error_code="INVALID_IDEMPOTENCY_KEY",
            retryable=False,
            error_reason="Email idempotency keys must contain 1 to 256 characters.",
        )
    if not isinstance(correlation_id, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", correlation_id):
        correlation_id = None
    provider_headers = dict(headers or {})
    if correlation_id:
        provider_headers.setdefault("X-PesaGuard-Correlation-ID", correlation_id)
    request = NotificationRequest(
        tenant_id="system",
        recipient=to,
        message=text,
        channel=CommunicationChannel.EMAIL,
        idempotency_key=idempotency_key,
        variables={
            "subject": subject,
            "html": markup,
            "reply_to": DEFAULT_REPLY_TO,
            "purpose": purpose_name,
            "from_email": sender,
            **({"headers": provider_headers} if provider_headers else {}),
            **({"tags": tags} if tags else {}),
        },
        correlation_id=correlation_id,
    )
    resend_error: Exception | None = None
    diagnostic_provider = os.getenv("PESAGUARD_EMAIL_DIAGNOSTIC_PROVIDER", "").strip().lower()
    if diagnostic_provider not in {"", "resend", "smtp"}:
        return MailResult(
            False,
            error_code="INVALID_DIAGNOSTIC_PROVIDER",
            error_reason="PESAGUARD_EMAIL_DIAGNOSTIC_PROVIDER must be resend or smtp.",
        )
    resend_configured = (
        diagnostic_provider != "smtp"
        and (bool(os.getenv("RESEND_API_KEY", "").strip()) or provider_send is not None)
    )
    if diagnostic_provider != "smtp" and not resend_configured:
        resend_error = CommunicationError(
            "Resend API key is not configured",
            code="PROVIDER_NOT_CONFIGURED",
        )
        _log_delivery_failure(
            purpose_name, "resend_primary", "resend", to, resend_error,
            fallback_message="RESEND_API_KEY is not configured.",
            correlation_id=correlation_id,
        )
    elif diagnostic_provider != "smtp":
        try:
            resend_provider = (
                provider_send
                if provider_send is not None
                else build_resend_email_provider(from_email=sender, reply_to=reply_to or reply_to_address()).send
            )
            result = resend_provider(request)
            message_id = _provider_message_id(result)
            provider_error = getattr(result, "error", None)
            if provider_error or not message_id:
                provider_error_name = "MissingMessageId"
                provider_status = None
                if isinstance(provider_error, dict):
                    provider_error_name = str(
                        provider_error.get("name") or provider_error.get("type") or "ResendError"
                    )[:100]
                    provider_message = str(
                        provider_error.get("message") or "Resend rejected the email."
                    )
                    try:
                        provider_status = int(provider_error.get("statusCode"))
                    except (TypeError, ValueError):
                        provider_status = None
                elif provider_error:
                    provider_error_name = type(provider_error).__name__
                    provider_message = str(provider_error)
                    provider_status = getattr(provider_error, "status_code", None)
                else:
                    provider_message = "Resend response did not include a message id."
                reason = _safe_delivery_error(provider_message)
                error_code = (
                    "PROVIDER_RATE_LIMITED" if provider_status == 429
                    else "PROVIDER_UNAVAILABLE" if provider_status is not None and provider_status >= 500
                    else "PROVIDER_NOT_CONFIGURED" if provider_status in {401, 403}
                    else "PROVIDER_REJECTED" if provider_error
                    else "PROVIDER_RESPONSE_INVALID"
                )
                resend_error = CommunicationError(
                    reason,
                    code=error_code,
                    status_code=provider_status,
                    error_name=provider_error_name,
                    provider_message=reason,
                )
                _log_delivery_failure(
                    purpose_name,
                    "resend_primary",
                    "resend",
                    to,
                    resend_error,
                    correlation_id=correlation_id,
                )
            else:
                logger.info(
                    "Transactional email accepted (event=%s, step=resend_primary, provider=resend, "
                    "sender=%s, recipient=%s, message_id=%s, correlation_id=%s).",
                    purpose_name,
                    sender,
                    mask_recipient(to),
                    message_id,
                    correlation_id or "unavailable",
                )
                return MailResult(True, message_id=message_id, provider="resend")
        except Exception as exc:  # noqa: BLE001 - provider errors need sanitized classification
            resend_error = exc
            _log_delivery_failure(purpose_name, "resend_primary", "resend", to, exc)

    uncertain_resend_codes = {
        "PROVIDER_TIMEOUT",
        "PROVIDER_REQUEST_ERROR",
        "PROVIDER_UNAVAILABLE",
        "PROVIDER_RESPONSE_INVALID",
    }
    resend_error_code = getattr(resend_error, "code", None)
    if resend_error_code in uncertain_resend_codes:
        return MailResult(
            False,
            error_code=resend_error_code,
            retryable=True,
            error_reason=(
                "Resend acceptance is unconfirmed; retry with the same idempotency key "
                "instead of sending through a second provider."
            ),
            provider="resend",
            fallback_used=False,
        )

    if diagnostic_provider == "resend":
        failure = resend_error or CommunicationError(
            "Resend failed without a provider error",
            code="PROVIDER_UNAVAILABLE",
        )
        return MailResult(
            False,
            error_code="EMAIL_DELIVERY_FAILED",
            retryable=bool(getattr(failure, "retryable", False)),
            error_reason=_safe_delivery_error(f"Resend {getattr(failure, 'code', 'PROVIDER_UNAVAILABLE')}: {failure}"),
            provider="none",
            fallback_used=False,
        )

    try:
        smtp_provider = build_smtp_email_provider().send
        result = smtp_provider(request)
        message_id = _provider_message_id(result)
        provider_error = getattr(result, "error", None)
        if provider_error or not message_id:
            raise CommunicationError(
                _safe_delivery_error(str(provider_error))
                if provider_error
                else "SMTP response did not include a message id.",
                code="PROVIDER_RESPONSE_INVALID" if not provider_error else "SMTP_DELIVERY_FAILED",
            )
        logger.info(
            "Transactional email accepted (event=%s, step=%s, provider=smtp, "
            "sender=%s, recipient=%s, message_id=%s).",
            purpose_name,
            "smtp_diagnostic" if diagnostic_provider == "smtp" else "smtp_fallback",
            os.getenv("SMTP_FROM_EMAIL", "configured SMTP sender"),
            mask_recipient(to),
            message_id,
        )
        return MailResult(
            True,
            message_id=message_id,
            provider="smtp",
            fallback_used=diagnostic_provider != "smtp",
        )
    except Exception as exc:  # noqa: BLE001 - any SMTP exception must be logged and surfaced as failure
        step = "smtp_diagnostic" if diagnostic_provider == "smtp" else "smtp_fallback"
        _log_delivery_failure(
            purpose_name,
            step,
            "smtp",
            to,
            exc,
            correlation_id=correlation_id,
        )
        if diagnostic_provider == "smtp":
            return MailResult(
                False,
                error_code=getattr(exc, "code", "SMTP_DELIVERY_FAILED"),
                retryable=bool(getattr(exc, "retryable", False)),
                error_reason=_safe_delivery_error(str(exc)),
                provider="none",
                fallback_used=False,
            )
        resend_code = getattr(resend_error, "code", "PROVIDER_UNAVAILABLE")
        smtp_code = getattr(exc, "code", "SMTP_DELIVERY_FAILED")
        resend_reason = _safe_delivery_error(str(resend_error or "Resend unavailable"))
        smtp_reason = _safe_delivery_error(str(exc))
        combined_reason = (
            f"Resend {resend_code}: {resend_reason}; "
            f"SMTP {smtp_code}: {smtp_reason}"
        )
        return MailResult(
            False,
            error_code="EMAIL_DELIVERY_FAILED",
            retryable=bool(getattr(resend_error, "retryable", False) or getattr(exc, "retryable", False)),
            error_reason=_safe_delivery_error(combined_reason),
            provider="none",
            fallback_used=True,
        )


def _provider_message_id(result: object) -> str | None:
    message_id = getattr(result, "provider_message_id", None)
    if not isinstance(message_id, str) or not message_id.strip():
        raw_response = getattr(result, "raw_response", None)
        if isinstance(raw_response, dict):
            message_id = raw_response.get("id")
    return message_id.strip() if isinstance(message_id, str) and message_id.strip() else None


def _log_delivery_failure(
    event: str,
    step: str,
    provider: str,
    recipient: str,
    error: Exception,
    *,
    fallback_message: str | None = None,
    correlation_id: str | None = None,
) -> None:
    cause = error.__cause__
    error_code = getattr(error, "code", "EMAIL_PROVIDER_EXCEPTION")
    error_name = getattr(error, "error_name", None) or type(cause or error).__name__
    status_code = getattr(error, "status_code", None)
    if status_code is None:
        status_code = getattr(cause, "status_code", None) or getattr(cause, "smtp_code", None)
    message = _safe_delivery_error(
        fallback_message
        or getattr(error, "provider_message", None)
        or str(cause or error)
    )
    masked_recipient = mask_recipient(recipient)
    if event in _AUTH_DELIVERY_EVENTS and provider in _LAST_AUTH_DELIVERY_ERRORS:
        with _AUTH_DELIVERY_ERRORS_LOCK:
            _LAST_AUTH_DELIVERY_ERRORS[provider] = {
                "event": event,
                "step": step,
                "errorCode": error_code,
                "errorName": error_name,
                "statusCode": status_code,
                "recipient": masked_recipient,
                "correlationId": correlation_id,
                "message": message,
                "occurredAt": datetime.now(UTC).isoformat(),
            }
    logger.error(
        "Email delivery diagnostic (event=%s, step=%s, provider=%s, errorCode=%s, "
        "errorName=%s, statusCode=%s, recipient=%s, correlation_id=%s, message=%s).",
        event,
        step,
        provider,
        error_code,
        error_name,
        status_code,
        masked_recipient,
        correlation_id or "unavailable",
        message,
    )


def _safe_delivery_error(message: str) -> str:
    safe_message = re.sub(r"\b\d{6}\b", "[redacted]", message)
    safe_message = re.sub(r"(?i)([?&]token=)[^&\s]+", r"\1[redacted]", safe_message)
    safe_message = re.sub(
        r"(?i)\b(password|secret|api[_-]?key|token)\b(?:\s*[:=]\s*|\s+)[^\s,;]+",
        r"\1=[redacted]",
        safe_message,
    )
    safe_message = re.sub(
        r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
        "[redacted recipient]",
        safe_message,
        flags=re.IGNORECASE,
    )
    safe_message = re.sub(r"\bre_[A-Za-z0-9_-]+\b", "[redacted API key]", safe_message)
    for key in ("SMTP_PASSWORD", "RESEND_API_KEY"):
        secret = os.getenv(key, "")
        if secret:
            safe_message = safe_message.replace(secret, "[redacted secret]")
    return re.sub(r"(?i)\bbearer\s+\S+", "Bearer [redacted]", safe_message)[:500]


def _verification_email_content(code: str, expires_in_minutes: int, title: str) -> tuple[str, str]:
    if not re.fullmatch(r"[0-9]{6}", code):
        raise ValueError("Verification codes must contain exactly six digits.")
    if expires_in_minutes != 5:
        raise ValueError("Verification codes must expire in five minutes.")
    escaped_code = html.escape(code)
    text = (
        f"{title}\n\n"
        "Enter this 6-digit verification code to confirm your email address and continue "
        "setting up your PesaGuard workspace.\n\n"
        f"Your verification code: {code}\n\n"
        f"This code expires in {expires_in_minutes} minutes.\n\n"
        "If you did not request this code, you can safely ignore this email—never share your "
        "verification code with anyone.\n\n"
        "Questions? Contact support@pesaguard.co.ke.\n\n"
        "© PesaGuard. All rights reserved."
    )
    markup = _layout(
        title,
        '<p style="margin:0 0 20px;color:#40584b;font-size:15px;line-height:1.7;">'
        "Enter this 6-digit verification code to confirm your email address and continue "
        "setting up your PesaGuard workspace.</p>"
        '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" '
        'style="width:100%;border-collapse:collapse;"><tr><td align="center" '
        'style="padding:21px 12px;background-color:#eaf7f0;border:1px solid #cfe9da;'
        'border-radius:10px;">'
        f'<span style="color:#145c3d;font-family:Arial,Helvetica,sans-serif;font-size:34px;'
        f'font-weight:700;letter-spacing:9px;line-height:1.2;font-variant-numeric:tabular-nums;">'
        f"{escaped_code}</span></td></tr></table>"
        f'<p style="margin:18px 0 0;color:#40584b;font-size:14px;line-height:1.6;">'
        f"This code expires in {expires_in_minutes} minutes.</p>"
        '<p style="margin:14px 0 0;color:#40584b;font-size:14px;line-height:1.6;">'
        "If you did not request this code, you can safely ignore this email—never share your "
        "verification code with anyone.</p>",
        preheader="Your PesaGuard email verification code.",
        eyebrow="Email Verification",
    )
    return text, markup


def send_verification_otp_email(
    *, to: str, code: str, expires_in_minutes: int, user_id: str, otp_window_id: str,
) -> MailResult:
    subject = "Verify your PesaGuard account"
    text, markup = _verification_email_content(code, expires_in_minutes, "Verify your email")
    return _send(
        to=to, subject=subject, text=text, markup=markup, purpose=EmailEvent.EMAIL_VERIFY,
        idempotency_key=f"otp-email-verify-{user_id}-{otp_window_id}",
    )


def send_request_tracking_otp_email(
    *, to: str, code: str, reference: str, challenge_id: str,
) -> MailResult:
    if not re.fullmatch(r"[0-9]{6}", code):
        raise ValueError("Request tracking codes must contain six digits.")
    if not re.fullmatch(r"[A-Z0-9-]{8,32}", reference):
        raise ValueError("Request reference is invalid.")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", challenge_id):
        raise ValueError("Request tracking challenge ID is invalid.")

    subject = "Your PesaGuard request tracking code"
    text = (
        f"Use this six-digit code to access request {reference}: {code}\n\n"
        "The code expires in five minutes and can only be used once. "
        "If you did not request it, you can safely ignore this email."
    )
    markup = _layout(
        "Track your request",
        "<p>Use this six-digit code to securely access your PesaGuard request:</p>"
        f'<p style="font-size:32px;font-weight:700;letter-spacing:8px">{html.escape(code)}</p>'
        f"<p>Request reference: <strong>{html.escape(reference)}</strong></p>"
        "<p>This code expires in five minutes and can only be used once. "
        "Never share it with anyone.</p>",
        preheader="Your secure PesaGuard request tracking code.",
        eyebrow="Request Update",
    )
    return _send(
        to=to,
        subject=subject,
        text=text,
        markup=markup,
        purpose=EmailEvent.REQUEST_TRACKING_OTP,
        idempotency_key=f"request-tracking-otp-{challenge_id}",
    )


def send_resend_otp_email(
    *, to: str, code: str, expires_in_minutes: int, user_id: str, otp_window_id: str,
) -> MailResult:
    subject = "Your new PesaGuard verification code"
    text, markup = _verification_email_content(code, expires_in_minutes, "Your new verification code")
    return _send(
        to=to, subject=subject, text=text, markup=markup, purpose=EmailEvent.RESEND_OTP,
        idempotency_key=f"otp-email-verify-{user_id}-{otp_window_id}",
    )


def send_verification_reminder_email(
    *, to: str, code: str, user_id: str, challenge_id: str,
    idempotency_key: str | None = None,
) -> MailResult:
    if not re.fullmatch(r"[0-9]{6}", code):
        raise ValueError("Verification reminder codes must contain six digits.")
    subject = "Complete your PesaGuard email verification"
    text = (
        f"Your PesaGuard account is still waiting for email verification. Use this code "
        f"within five minutes: {code}\n\n"
        "If you did not create this account, you can safely ignore this email."
    )
    markup = _layout(
        "Complete email verification",
        '<p>Your PesaGuard account is still waiting for email verification.</p>'
        f'<p style="font-size:32px;font-weight:700;letter-spacing:8px">{html.escape(code)}</p>'
        '<p>This code expires in five minutes. If you did not create this account, '
        "you can safely ignore this email.</p>",
        preheader="Your PesaGuard email is still unverified.",
        eyebrow="Email Verification Reminder",
    )
    return _send(
        to=to,
        subject=subject,
        text=text,
        markup=markup,
        purpose=EmailEvent.EMAIL_VERIFY,
        idempotency_key=idempotency_key or f"verification-reminder/{user_id}/{challenge_id}",
    )


def send_email_change_verification_email(
    *, to: str, code: str, user_id: str, challenge_id: str,
) -> MailResult:
    if not re.fullmatch(r"[0-9]{6}", code):
        raise ValueError("Email change codes must contain six digits.")
    subject = "Confirm your new PesaGuard email address"
    text = (
        f"Use this code within five minutes to confirm your new PesaGuard email address: {code}\n\n"
        "If you did not request this change, do not share the code and contact PesaGuard support."
    )
    markup = _layout(
        "Confirm your new email address",
        '<p>Use this code to confirm your new PesaGuard email address:</p>'
        f'<p style="font-size:32px;font-weight:700;letter-spacing:8px">{html.escape(code)}</p>'
        '<p>This code expires in five minutes and can only be used once. '
        "If you did not request this change, do not share the code and contact support.</p>",
        preheader="Confirm the email address for your PesaGuard account.",
        eyebrow="Account Security",
    )
    return _send(
        to=to,
        subject=subject,
        text=text,
        markup=markup,
        purpose=EmailEvent.CREDENTIALS_CHANGED,
        idempotency_key=f"email-change-verification/{user_id}/{challenge_id}",
    )


def send_password_reset_otp_email(
    *, to: str, code: str, expires_in_minutes: int, user_id: str, otp_window_id: str,
) -> MailResult:
    if not re.fullmatch(r"[0-9]{6}", code) or expires_in_minutes != 5:
        raise ValueError("Password reset codes must be six digits and expire in five minutes.")
    subject = "Reset your PesaGuard password"
    text = (
        f"Use this password reset code within {expires_in_minutes} minutes: {code}\n\n"
        "If you did not request a password reset, you can safely ignore this email."
    )
    markup = _layout(
        "Reset your password",
        f'<p>Use this code to reset your PesaGuard password:</p>'
        f'<p style="font-size:32px;font-weight:700;letter-spacing:8px">{html.escape(code)}</p>'
        f"<p>This code expires in {expires_in_minutes} minutes.</p>",
    )
    return _send(
        to=to, subject=subject, text=text, markup=markup, purpose=EmailEvent.PASSWORD_RESET_OTP,
        idempotency_key=f"otp-password-reset-{user_id}-{otp_window_id}",
    )


def send_password_reset_email(
    *,
    to: str,
    reset_url: str,
    user_id: str,
    reset_id: str,
    expires_in_minutes: int = 15,
    correlation_id: str | None = None,
) -> MailResult:
    safe_reset_url = _safe_one_time_url(reset_url, path="/reset-password")
    if safe_reset_url is None:
        raise ValueError("Password reset URL must be a one-time PesaGuard app link.")
    if not isinstance(expires_in_minutes, int) or isinstance(expires_in_minutes, bool) or expires_in_minutes < 1:
        raise ValueError("Password reset link expiry must be a positive number of minutes.")
    subject = "Reset your PesaGuard password"
    text = (
        "If you requested a password reset for a PesaGuard account, use the secure link below. "
        f"This link expires in {expires_in_minutes} minutes and can be used once.\n\n"
        f"Reset your password: {safe_reset_url}\n\n"
        "If you did not request a password reset, you can safely ignore this email."
    )
    escaped_url = html.escape(safe_reset_url, quote=True)
    markup = _layout(
        "Reset your password",
        '<p>If you requested a password reset for a PesaGuard account, use the button below.</p>'
        '<table role="presentation" cellspacing="0" cellpadding="0"><tr>'
        '<td align="center" bgcolor="#145c3d" style="background-color:#145c3d;border-radius:7px">'
        f'<a href="{escaped_url}" style="display:inline-block;padding:13px 20px;'
        'border-radius:7px;background-color:#145c3d;color:#ffffff;font-family:Arial,Helvetica,sans-serif;'
        'font-size:14px;line-height:1.2;font-weight:700;text-decoration:none">Reset your password</a>'
        "</td></tr></table>"
        f'<p style="margin:20px 0 0;color:#40584b;font-size:14px;line-height:1.6;">'
        f"This link expires in {expires_in_minutes} minutes and can only be used once.</p>"
        '<p style="margin:12px 0 0;color:#40584b;font-size:14px;line-height:1.6;">'
        "If you did not request a password reset, you can safely ignore this email.</p>"
        '<p style="margin:20px 0 0;color:#52635a;font-size:12px;line-height:1.6;">'
        "If the button does not work, copy and paste this link into your browser:<br>"
        f'<a href="{escaped_url}" style="color:#145c3d;word-break:break-all">{escaped_url}</a></p>',
        preheader="A secure, single-use link to reset your PesaGuard password.",
        eyebrow="Account Recovery",
    )
    return _send(
        to=to,
        subject=subject,
        text=text,
        markup=markup,
        purpose="password_reset_link",
        idempotency_key=f"password-reset-link/{user_id}/{reset_id}",
        from_email="PesaGuard Security <security@pesaguard.co.ke>",
        reply_to=DEFAULT_REPLY_TO,
        correlation_id=correlation_id,
    )


def send_login_security_otp_email(
    *, to: str, code: str, ip_address: str, device: str, user_id: str, otp_window_id: str,
    expires_in_minutes: int = 5,
) -> MailResult:
    if not re.fullmatch(r"[0-9]{6}", code) or expires_in_minutes != 5:
        raise ValueError("Sign-in verification codes must be six digits and expire in five minutes.")
    subject = "Confirm your PesaGuard sign-in"
    text = f"Your sign-in verification code is {code}. It expires in {expires_in_minutes} minutes. Device: {device}. IP: {ip_address}."
    markup = _layout(
        "Confirm your sign-in",
        f'<p>Use this verification code to complete your sign-in:</p>'
        f'<p style="font-size:32px;font-weight:700;letter-spacing:8px">{html.escape(code)}</p>'
        f"<p>This code expires in {expires_in_minutes} minutes.</p>"
        f"<p>This request came from {html.escape(device)} ({html.escape(ip_address)}).</p>",
    )
    return _send(
        to=to, subject=subject, text=text, markup=markup, purpose=EmailEvent.LOGIN_2FA_OTP,
        idempotency_key=f"otp-login-security-{user_id}-{otp_window_id}",
    )


def send_account_notice_email(
    *, to: str, subject: str, text: str, template_type: str, idempotency_key: str,
) -> MailResult:
    return send_transactional_email(
        to=to,
        subject=subject,
        text=text,
        markup=_layout(subject, f"<p>{html.escape(text)}</p>"),
        template_type=template_type,
        idempotency_key=idempotency_key,
    )


def send_transactional_email(
    *,
    to: str,
    subject: str,
    text: str,
    markup: str,
    template_type: str,
    idempotency_key: str,
    from_email: str | None = None,
    reply_to: str | None = None,
    headers: dict[str, str] | None = None,
    tags: list[dict[str, str]] | None = None,
) -> MailResult:
    return _send(
        to=to,
        subject=subject,
        text=text,
        markup=markup,
        purpose=template_type,
        idempotency_key=idempotency_key,
        from_email=from_email,
        reply_to=reply_to,
        headers=headers,
        tags=tags,
    )


def send_welcome_onboarding_email(
    *,
    to: str,
    dashboard_url: str,
    user_id: str,
    full_name: str | None = None,
    first_name: str | None = None,
) -> MailResult:
    recipient_name = _plain_label(full_name or first_name or "there") or "there"
    safe_name = html.escape(recipient_name, quote=True)
    workspace_url = _safe_workspace_url(dashboard_url)
    safe_url = html.escape(workspace_url, quote=True)
    subject = "Welcome to PesaGuard"
    steps = (
        ("Organization Profile", "Add your organization details."),
        ("Organization Verification", "Provide the information needed to verify your organization."),
        ("M-Pesa source setup", "Connect the M-Pesa source you use to receive payments."),
        ("Reconciliation rules", "Set the rules PesaGuard will use to match payments."),
        ("Security and access controls", "Choose who can access the workspace and what they can do."),
        ("Workspace activation", "Review the setup and activate your workspace."),
    )
    text_steps = "\n".join(f"- {label}: {description}" for label, description in steps)
    html_steps = "".join(
        '<tr><td width="18" valign="top" style="width:18px;padding:0 0 10px;color:#2ecc87;'
        'font-size:16px;line-height:1.5;">&bull;</td>'
        '<td valign="top" style="padding:0 0 10px;color:#40584b;font-size:14px;line-height:1.55;">'
        f'<strong style="color:#173a2a;">{html.escape(label)}</strong> '
        f"{html.escape(description)}</td></tr>"
        for label, description in steps
    )
    text = (
        f"Welcome to PesaGuard\n\nHello {recipient_name},\n\n"
        "Your workspace is ready for its first setup steps.\n\n"
        "What you can do next:\n"
        f"{text_steps}\n\n"
        "After activation, reconcile M-Pesa payments in KES, with payment times shown in "
        "Africa/Nairobi.\n\n"
        f"Continue workspace setup: {workspace_url}\n\n"
        "For your security, never share your password or verification code with anyone.\n\n"
        "Questions? Contact support@pesaguard.co.ke.\n\n"
        "© PesaGuard. All rights reserved."
    )
    markup = _layout(
        "Welcome to your workspace",
        f'<p style="margin:0 0 12px;color:#173a2a;font-size:16px;font-weight:700;line-height:1.5;">'
        f"Hello {safe_name},</p>"
        '<p style="margin:0 0 22px;color:#40584b;font-size:15px;line-height:1.7;">'
        "Your PesaGuard workspace is ready for its first setup steps.</p>"
        '<p style="margin:0 0 12px;color:#173a2a;font-size:15px;font-weight:700;line-height:1.5;">'
        "What you can do next</p>"
        '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" '
        f'style="width:100%;border-collapse:collapse;">{html_steps}</table>'
        '<p style="margin:7px 0 22px;color:#40584b;font-size:14px;line-height:1.6;">'
        "After activation, reconcile M-Pesa payments in KES, with payment times shown in "
        "Africa/Nairobi.</p>"
        '<table role="presentation" cellspacing="0" cellpadding="0" border="0" '
        'style="border-collapse:collapse;"><tr><td align="center" bgcolor="#145c3d" '
        'style="background-color:#145c3d;border-radius:7px;">'
        f'<a href="{safe_url}" style="display:inline-block;padding:13px 20px;color:#ffffff;'
        'font-family:Arial,Helvetica,sans-serif;font-size:14px;font-weight:700;line-height:1.2;'
        'text-decoration:none;">Continue workspace setup</a>'
        '</td></tr></table>'
        '<p style="margin:20px 0 0;color:#52635a;font-size:12px;line-height:1.6;">'
        "For your security, never share your password or verification code with anyone.</p>",
        preheader="Your PesaGuard workspace is ready for setup.",
        eyebrow="Welcome to PesaGuard",
    )
    return _send(
        to=to, subject=subject, text=text, markup=markup, purpose=EmailEvent.FIRST_TIME_EMAIL_VERIFIED,
        idempotency_key=f"welcome-email/{user_id}",
    )


def send_new_login_detected_email(
    *,
    to: str,
    user_id: str,
    login_event_id: str,
    ip_address: str,
    country: str,
    device: str,
    occurred_at: datetime | None = None,
) -> MailResult:
    ip_address = _plain_label(ip_address, limit=64)
    country = _plain_label(country, limit=80)
    device = _plain_label(device, limit=120)
    event_time = occurred_at or datetime.now(UTC)
    if event_time.tzinfo is None:
        event_time = event_time.replace(tzinfo=UTC)
    event_time = event_time.astimezone(UTC)
    utc_label = event_time.strftime("%d %b %Y, %H:%M:%S UTC")
    try:
        nairobi_label = event_time.astimezone(ZoneInfo("Africa/Nairobi")).strftime("%d %b %Y, %H:%M:%S EAT")
    except Exception:
        nairobi_label = "Unavailable"
    subject = "New sign-in detected on your PesaGuard account"
    security_url = _account_security_url()
    text = (
        "A new sign-in to your PesaGuard account was completed from a device or location not previously recorded.\n\n"
        f"Device: {device}\nIP address: {ip_address}\nCountry/region code: {country}\n"
        f"Time (East Africa): {nairobi_label}\nTime (UTC): {utc_label}\n\n"
        "If you do not recognize this completed sign-in, review your active sessions, secure your account, "
        f"and contact support: {security_url}"
    )
    markup = _layout(
        "New sign-in detected",
        '<p>A sign-in to your PesaGuard account was completed from a device or location not previously recorded.</p>'
        '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" '
        'style="border-collapse:collapse;background:#f4f8f5;border:1px solid #dce8df;border-radius:8px;">'
        f'<tr><td style="padding:12px 16px;color:#52635a;font-size:12px;">DEVICE</td>'
        f'<td style="padding:12px 16px;color:#15251b;font-size:14px;font-weight:600;">{html.escape(device)}</td></tr>'
        f'<tr><td style="padding:12px 16px;color:#52635a;font-size:12px;">IP ADDRESS</td>'
        f'<td style="padding:12px 16px;color:#15251b;font-size:14px;">{html.escape(ip_address)}</td></tr>'
        f'<tr><td style="padding:12px 16px;color:#52635a;font-size:12px;">COUNTRY / REGION CODE</td>'
        f'<td style="padding:12px 16px;color:#15251b;font-size:14px;">{html.escape(country)}</td></tr>'
        f'<tr><td style="padding:12px 16px;color:#52635a;font-size:12px;">TIME (EAT)</td>'
        f'<td style="padding:12px 16px;color:#15251b;font-size:14px;">{html.escape(nairobi_label)}</td></tr>'
        f'<tr><td style="padding:12px 16px;color:#52635a;font-size:12px;">TIME (UTC)</td>'
        f'<td style="padding:12px 16px;color:#15251b;font-size:14px;">{html.escape(utc_label)}</td></tr>'
        '</table>'
        f"{_email_action_button('Review active sessions', security_url)}"
        '<p style="margin-top:18px;">If you did not complete this sign-in, change your password, revoke unfamiliar sessions, '
        'and contact <a href="mailto:support@pesaguard.co.ke">PesaGuard support</a>.</p>',
        preheader="A new device or location completed a sign-in to your PesaGuard account.",
        eyebrow="Account security",
    )
    return _send(
        to=to,
        subject=subject,
        text=text,
        markup=markup,
        purpose=EmailEvent.NEW_LOGIN_DETECTED,
        idempotency_key=f"login-alert/{user_id}/{login_event_id}",
    )


def send_event_email(
    *,
    event: EmailEvent,
    to: str,
    subject: str,
    text: str,
    idempotency_key: str,
    markup: str | None = None,
) -> MailResult:
    """Send an event-specific notification through the centralized Resend adapter."""
    email_markup = markup or _layout(subject, f"<p>{html.escape(text)}</p>")
    return _send(
        to=to,
        subject=subject,
        text=text,
        markup=email_markup,
        purpose=event,
        idempotency_key=idempotency_key,
    )


def send_onboarding_completed_email(
    *, to: str, user_id: str, event_id: str, workspace_name: str, dashboard_url: str,
) -> MailResult:
    """Confirm onboarding receipt without implying administrator approval."""
    workspace_name = _plain_label(workspace_name)
    safe_workspace = html.escape(workspace_name, quote=True)
    safe_base = _safe_workspace_url(dashboard_url, fallback_path="/onboarding/status")
    parsed_base = urlsplit(safe_base)
    workspace_url = _safe_workspace_url(
        f"{parsed_base.scheme}://{parsed_base.netloc}/onboarding/status",
        fallback_path="/onboarding/status",
    )
    subject = "Your PesaGuard onboarding is complete"
    text = (
        f"Your onboarding details for {workspace_name} have been received. "
        "The PesaGuard review team will assess your application. Dashboard access remains "
        f"restricted until administrator approval and workspace activation. Check your application status: {workspace_url}"
    )
    markup = _layout(
        "Your onboarding is complete",
        f'<p>Your onboarding details for <strong>{safe_workspace}</strong> have been received.</p>'
        "<p>The PesaGuard review team will assess your application. Dashboard access remains "
        "restricted until administrator approval and workspace activation.</p>"
        f"{_email_action_button('Check application status', workspace_url)}",
        preheader="Your onboarding details have been received for review.",
        eyebrow="Application Review",
    )
    return _send(
        to=to,
        subject=subject,
        text=text,
        markup=markup,
        purpose=EmailEvent.ONBOARDING_COMPLETED,
        idempotency_key=f"onboarding-completed/{user_id}/{event_id}",
    )


def send_password_changed_email(*, to: str, user_id: str, event_id: str) -> MailResult:
    subject = "Your PesaGuard password was changed"
    text = (
        "Your PesaGuard password was changed. If you did not make this change, "
        "reset your password and contact support@pesaguard.co.ke immediately."
    )
    security_url = _account_security_url()
    text += f" Review account security: {security_url}"
    markup = _layout(
        "Password changed",
        '<p>Your PesaGuard password was changed.</p>'
        f"{_email_action_button('Review account security', security_url)}"
        '<p style="margin-top:18px;">If you did not make this change, reset your password and contact '
        '<a href="mailto:support@pesaguard.co.ke">PesaGuard support</a> immediately.</p>',
    )
    return send_event_email(
        event=EmailEvent.PASSWORD_CHANGED,
        to=to,
        subject=subject,
        text=text,
        markup=markup,
        idempotency_key=f"password-changed/{user_id}/{event_id}",
    )


def queue_account_email_changed_email(
    session,
    *,
    tenant_id: str,
    user_id: str,
    organization_id: str | None = None,
    recipient: str,
    recipient_name: str,
    event_id: str,
    changed_at: datetime,
    recipient_role: Literal["new", "previous"] = "new",
) -> object:
    """Queue the post-verification confirmation or prior-address security notice."""
    normalized_recipient = str(recipient or "").strip().lower()
    if not normalized_recipient or not user_id or not event_id or recipient_role not in {"new", "previous"}:
        raise ValueError("A verified recipient and stable email-change event are required.")
    name = _plain_label(recipient_name) or "PesaGuard account holder"
    changed_at_text = changed_at.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
    if recipient_role == "previous":
        subject = "Your PesaGuard account email was changed"
        text = (
            f"Hello {name},\n\nThe verified sign-in email for your PesaGuard account was changed "
            f"at {changed_at_text}. This address is no longer the account's sign-in email.\n\n"
            "If you did not make this change, reset your password and contact "
            "support@pesaguard.co.ke immediately."
        )
        heading = "Account email changed"
        body = (
            f"<p>Hello {html.escape(name)},</p>"
            f"<p>The verified sign-in email for your PesaGuard account was changed at "
            f"<strong>{html.escape(changed_at_text)}</strong>. This address is no longer the "
            "account's sign-in email.</p>"
        )
        idempotency_key = f"account-email-changed/{user_id}/{event_id}/previous"
    else:
        subject = "Your PesaGuard account email has changed"
        text = (
            f"Hello {name},\n\nYour PesaGuard account email was changed to {normalized_recipient} "
            f"and verified at {changed_at_text}.\n\n"
            "If you did not make this change, reset your password and contact "
            "support@pesaguard.co.ke immediately."
        )
        heading = "Account email changed"
        body = (
            f"<p>Hello {html.escape(name)},</p>"
            f"<p>Your PesaGuard account email was changed to "
            f"<strong>{html.escape(normalized_recipient)}</strong> and verified at "
            f"<strong>{html.escape(changed_at_text)}</strong>.</p>"
        )
        idempotency_key = f"account-email-changed/{user_id}/{event_id}"
    markup = _layout(
        heading,
        body
        + f'<p>If you did not make this change, <a href="{html.escape(app_url("/forgot-password"), quote=True)}">'
        "reset your password</a> and contact "
        '<a href="mailto:support@pesaguard.co.ke">PesaGuard support</a> immediately.</p>',
        preheader="Your PesaGuard account email was changed.",
        eyebrow="Account Security",
    )
    from .application.notification_service import NotificationService
    from .core.enums import CommunicationPriority
    from .providers.email import CentralizedTransactionalEmailProvider

    notification = NotificationService(
        session,
        CentralizedTransactionalEmailProvider(),
    ).enqueue(NotificationRequest(
        tenant_id=tenant_id,
        recipient=normalized_recipient,
        message=text,
        channel=CommunicationChannel.EMAIL,
        priority=CommunicationPriority.HIGH,
        template_id="email.catalog.account_email_changed",
        idempotency_key=idempotency_key,
        variables={
            "purpose": EmailEvent.CREDENTIALS_CHANGED.value,
            "subject": subject,
            "text": text,
            "html": markup,
            "catalog_key": "account_email_changed",
            "event_reference": event_id,
            "notification_recipient_role": recipient_role,
        },
        correlation_id=event_id[:128],
    ))
    from .email_catalog import queue_security_in_app_notification

    queue_security_in_app_notification(
        session,
        key="account_email_changed",
        tenant_id=tenant_id,
        user_id=user_id,
        organization_id=organization_id,
        event_id=event_id,
    )
    return notification


def send_credentials_changed_email(
    *, to: str, user_id: str, event_id: str, credential_label: str,
) -> MailResult:
    credential_label = _plain_label(credential_label, limit=100)
    safe_label = html.escape(credential_label)
    subject = "A PesaGuard credential was changed"
    text = (
        f"{credential_label} was created, rotated, or revoked on your PesaGuard account. "
        "If you did not make this change, contact support@pesaguard.co.ke."
    )
    security_url = _account_security_url()
    text += f" Review account security: {security_url}"
    markup = _layout(
        "Credential changed",
        f"<p>{safe_label} was created, rotated, or revoked on your PesaGuard account.</p>"
        f"{_email_action_button('Review account security', security_url)}"
        '<p style="margin-top:18px;">If you did not make this change, contact '
        '<a href="mailto:support@pesaguard.co.ke">PesaGuard support</a>.</p>',
    )
    return send_event_email(
        event=EmailEvent.CREDENTIALS_CHANGED,
        to=to,
        subject=subject,
        text=text,
        markup=markup,
        idempotency_key=f"credentials-changed/{user_id}/{event_id}",
    )


def send_excess_otp_attempts_email(
    *, to: str, user_id: str, challenge_id: str, purpose: str,
) -> MailResult:
    purpose = _plain_label(purpose, limit=60)
    subject = "Too many verification attempts on your PesaGuard account"
    text = (
        f"The maximum number of attempts was reached for a {purpose} code. "
        "Request a new code if this was you. If not, contact support@pesaguard.co.ke."
    )
    markup = _layout(
        "Verification attempts blocked",
        f"<p>The maximum number of attempts was reached for a {html.escape(purpose)} code.</p>"
        '<p>Request a new code if this was you. If not, contact '
        '<a href="mailto:support@pesaguard.co.ke">PesaGuard support</a>.</p>',
    )
    return send_event_email(
        event=EmailEvent.EXCESS_OTP_ATTEMPTS,
        to=to,
        subject=subject,
        text=text,
        markup=markup,
        idempotency_key=f"excess-otp-attempts/{user_id}/{challenge_id}",
    )


def send_org_verification_status_email(
    *,
    to: str,
    organization_id: str,
    event_id: str,
    organization_name: str,
    status: str,
    details: str,
    dashboard_url: str | None = None,
) -> MailResult:
    status_key = _plain_label(status, limit=40).upper()
    status_copy = {
        "VERIFIED": ("verified", "Your organization has been verified. Continue to the next setup step."),
        "REJECTED": (
            "needs an update",
            "Review your organization documents in the workspace and submit the requested updates.",
        ),
        "NEEDS_ATTENTION": (
            "needs attention",
            "Review the organization documents in your workspace and provide any requested updates.",
        ),
        "REVIEW_REQUIRED": (
            "needs attention",
            "Review the organization documents in your workspace and provide any requested updates.",
        ),
    }.get(status_key)
    if status_copy is None:
        raise ValueError("Unsupported organization verification status.")
    display_status, next_step = status_copy
    organization_name = _plain_label(organization_name)
    safe_name = html.escape(organization_name, quote=True)
    _safe_workspace_url(dashboard_url or app_url("/onboarding"))
    workspace_url = app_url("/onboarding/status" if status_key == "VERIFIED" else "/onboarding/documents")
    safe_url = html.escape(workspace_url, quote=True)
    subject = f"PesaGuard organization verification: {display_status}"
    text = f"Verification for {organization_name} {display_status}. {next_step} Open your workspace: {workspace_url}"
    markup = _layout(
        "Organization verification update",
        f"<p>Verification for <strong>{safe_name}</strong> {html.escape(display_status)}.</p>"
        f"<p>{html.escape(next_step)}</p>"
        f"{_email_action_button('Review organization status' if status_key == 'VERIFIED' else 'Review organization documents', workspace_url)}",
        preheader="An update is available for your organization verification.",
        eyebrow="Organization Verification",
    )
    del details
    return send_event_email(
        event=EmailEvent.ORG_VERIFICATION_STATUS,
        to=to,
        subject=subject,
        text=text,
        markup=markup,
        idempotency_key=f"org-verification/{organization_id}/{event_id}",
    )


def send_team_invite_email(
    *,
    to: str,
    invitation_id: str,
    workspace_name: str,
    invited_by: str,
    invite_url: str,
    organization_id: str | None = None,
    role: str = "auditor",
    expires_in_days: int = 7,
    invitee_name: str | None = None,
) -> MailResult:
    safe_invite_url = _safe_one_time_url(invite_url, path="/accept-invite")
    if safe_invite_url is None:
        raise ValueError("Invitation URL must be a one-time PesaGuard app link.")
    if not isinstance(expires_in_days, int) or isinstance(expires_in_days, bool) or expires_in_days < 1:
        raise ValueError("Invitation expiry must be a positive number of days.")
    if invitee_name is not None and (not isinstance(invitee_name, str) or len(invitee_name) > 160):
        raise ValueError("Invitation recipient name must be 160 characters or fewer.")
    workspace_name = _plain_label(workspace_name)
    invited_by = _plain_label(invited_by)
    invitee_name = _plain_label(invitee_name, limit=160)
    role = _plain_label(role, limit=60)
    role_key = role.lower()
    role_label = {
        "owner": "Owner",
        "super-admin": "Super Admin",
        "analyst": "Analyst",
        "auditor": "Auditor",
    }.get(role_key, role.replace("-", " ").title())
    role_description = {
        "analyst": "Analyze transactions and reconciliation, investigate discrepancies, and access permitted reporting.",
        "auditor": "Read-only access to transaction records, reconciliation history, reports, and audit trails.",
        "owner": "Administration of this tenant workspace, its members, integrations, and settings.",
        "super-admin": "Platform-wide administration across PesaGuard tenants.",
    }.get(role_key, "Workspace access follows the permissions assigned to this role.")
    invited_email = _plain_label(to, limit=254).lower()
    safe_workspace = html.escape(workspace_name, quote=True)
    safe_inviter = html.escape(invited_by, quote=True)
    safe_invitee_name = html.escape(invitee_name, quote=True)
    safe_role = html.escape(role_label, quote=True)
    safe_role_description = html.escape(role_description, quote=True)
    safe_email = html.escape(invited_email, quote=True)
    safe_url = html.escape(safe_invite_url, quote=True)
    subject = f"You're invited to join {workspace_name} on PesaGuard"
    text = (
        (f"Hi {invitee_name},\n\n" if invitee_name else "")
        + f"{invited_by} invited you to join {workspace_name} on PesaGuard as {role_label}.\n"
        + f"Invited email: {invited_email}\n"
        + f"Role access: {role_description}\n\n"
        + "Next steps:\n"
        + f"1. Open your secure invitation link within {expires_in_days} days: {safe_invite_url}\n"
        + f"2. Sign in or create a PesaGuard account using {invited_email}.\n"
        + "3. Review the invitation and select Accept Invitation. Your workspace access starts after you accept.\n\n"
        + "Security: If you were not expecting this invitation, do not use the link. "
        + "Contact the person who invited you or PesaGuard support."
    )
    markup_content = (
        (f"<p>Hi <strong>{safe_invitee_name}</strong>,</p>" if invitee_name else "")
        + f"<p>{safe_inviter} invited you to join <strong>{safe_workspace}</strong> on PesaGuard "
        + f"as <strong>{safe_role}</strong>.</p>"
        + f"<p><strong>Invited email:</strong> {safe_email}</p>"
        + f"<p><strong>Role access:</strong> {safe_role_description}</p>"
        + '<table role="presentation" cellspacing="0" cellpadding="0" border="0" '
        + 'style="border-collapse:collapse;"><tr><td align="center" bgcolor="#145c3d" '
        + 'style="background-color:#145c3d;border-radius:7px;">'
        + f'<a href="{safe_url}" style="display:inline-block;padding:13px 20px;color:#ffffff;'
        + 'font-family:Arial,Helvetica,sans-serif;font-size:14px;font-weight:700;'
        + 'text-decoration:none;">Accept invitation</a></td></tr></table>'
        + f'<p style="margin:18px 0 0;color:#40584b;font-size:14px;line-height:1.6;">'
        + f"<strong>What to do next</strong><br>"
        + f"1. Accept this invitation within {expires_in_days} days.<br>"
        + f"2. Sign in or create your PesaGuard account with {safe_email}.<br>"
        + "3. Review the invitation and select Accept Invitation to activate your access.</p>"
        + '<p style="margin:12px 0 0;color:#52635a;font-size:12px;line-height:1.6;">'
        + f"If the button does not work, copy and paste this link: <a href=\"{safe_url}\" "
        + f'style="color:#145c3d;word-break:break-all;">{safe_url}</a></p>'
        + '<p style="margin:16px 0 0;color:#52635a;font-size:12px;line-height:1.6;">'
        + "If you were not expecting this invitation, do not use the link. "
        + "Contact the person who invited you or PesaGuard support.</p>"
    )
    markup = _layout(
        "You've been invited",
        markup_content,
        preheader=f"Join {workspace_name} on PesaGuard as {role_label}.",
        eyebrow="Team Invitation",
    )
    scope = organization_id or workspace_name
    return send_event_email(
        event=EmailEvent.TEAM_INVITE_SENT,
        to=to,
        subject=subject,
        text=text,
        markup=markup,
        idempotency_key=f"team-invite/{scope}/{invitation_id}",
    )


def send_team_invitation_expiring_email(
    *,
    to: str,
    invitation_id: str,
    organization_id: str,
    workspace_name: str,
    inviter_name: str,
    role: str,
    invite_url: str,
    expires_at: datetime,
    idempotency_key: str | None = None,
) -> MailResult:
    safe_invite_url = _safe_one_time_url(invite_url, path="/accept-invite")
    if safe_invite_url is None:
        raise ValueError("Invitation URL must be a one-time PesaGuard app link.")
    workspace_name = _plain_label(workspace_name)
    inviter_name = _plain_label(inviter_name)
    role = _plain_label(role, limit=60)
    expiry = expires_at.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
    safe_workspace = html.escape(workspace_name, quote=True)
    safe_inviter = html.escape(inviter_name, quote=True)
    safe_role = html.escape(role, quote=True)
    safe_url = html.escape(safe_invite_url, quote=True)
    safe_expiry = html.escape(expiry)
    subject = f"Reminder: your invitation to {workspace_name} is expiring"
    text = (
        f"{inviter_name} invited you to join {workspace_name} on PesaGuard as {role}. "
        f"Accept before {expiry}: {safe_invite_url}"
    )
    markup = _layout(
        "Your organization invitation is expiring",
        f"<p>{safe_inviter} invited you to join <strong>{safe_workspace}</strong> "
        f"on PesaGuard as <strong>{safe_role}</strong>.</p>"
        f"<p>This invitation expires at {safe_expiry}.</p>"
        '<p><a href="' + safe_url + '" style="color:#145c3d;font-weight:700;">Accept invitation</a></p>',
        preheader=f"Your invitation to {workspace_name} is expiring soon.",
        eyebrow="Team Invitation",
    )
    recipient_digest = hashlib.sha256(to.strip().lower().encode("utf-8")).hexdigest()[:16]
    return send_event_email(
        event=EmailEvent.TEAM_INVITE_SENT,
        to=to,
        subject=subject,
        text=text,
        markup=markup,
        idempotency_key=idempotency_key or (
            f"team-invite-expiring/{organization_id}/{invitation_id}/"
            f"{expires_at.astimezone(UTC).strftime('%Y%m%dT%H%M%SZ')}/{recipient_digest}"
        ),
    )


def send_security_alert_email(
    *, to: str, user_id: str, event_id: str, alert_type: str,
) -> MailResult:
    alert_copy = {
        "new_sign_in": ("New sign-in detected", "A new sign-in to your PesaGuard account was detected."),
        "security_event": ("Security update", "A security-related change was made to your PesaGuard account."),
    }.get(alert_type)
    if alert_copy is None:
        raise ValueError("Unsupported security alert type.")
    title, description = alert_copy
    subject = f"{title} on your PesaGuard account"
    text = (
        f"{description} If you do not recognize this activity, change your password "
        "and contact support@pesaguard.co.ke immediately."
    )
    security_url = _account_security_url()
    text += f" Review account security: {security_url}"
    markup = _layout(
        title,
        f"<p>{html.escape(description)}</p>"
        f"{_email_action_button('Review account security', security_url)}"
        '<p style="margin-top:18px;">If you do not recognize this activity, change your password and contact '
        '<a href="mailto:support@pesaguard.co.ke" style="color:#145c3d;font-weight:700;">'
        "support@pesaguard.co.ke</a> immediately.</p>",
        eyebrow="Security Alert",
    )
    return send_event_email(
        event=EmailEvent.SYSTEM_ALERT,
        to=to,
        subject=subject,
        text=text,
        markup=markup,
        idempotency_key=f"security-alert/{user_id}/{event_id}",
    )


def send_onboarding_saved_reminder_email(
    *,
    to: str,
    user_id: str,
    event_id: str,
    workspace_name: str,
    dashboard_url: str,
) -> MailResult:
    workspace_name = _plain_label(workspace_name)
    safe_name = html.escape(workspace_name, quote=True)
    workspace_url = _safe_workspace_url(dashboard_url, fallback_path="/onboarding")
    safe_url = html.escape(workspace_url, quote=True)
    subject = "Continue setting up your PesaGuard workspace"
    text = (
        f"Your setup progress for {workspace_name} was saved. Continue onboarding when you are ready: "
        f"{workspace_url}"
    )
    markup = _layout(
        "Your setup progress is saved",
        f'<p>Your setup progress for <strong>{safe_name}</strong> is saved.</p>'
        '<p>Continue when you are ready. You can review your organization profile, verification, '
        "M-Pesa source, reconciliation rules, and access settings as you complete setup.</p>"
        f'<p><a href="{safe_url}" style="color:#145c3d;font-weight:700;">Continue workspace setup</a></p>',
        preheader="Your PesaGuard onboarding progress is saved.",
        eyebrow="Onboarding Reminder",
    )
    return send_event_email(
        event=EmailEvent.ONBOARDING_SAVED_REMINDER,
        to=to,
        subject=subject,
        text=text,
        markup=markup,
        idempotency_key=f"onboarding-saved-reminder/{user_id}/{event_id}",
    )


def send_workspace_activated_email(
    *,
    to: str,
    user_id: str,
    event_id: str,
    workspace_name: str,
    dashboard_url: str,
) -> MailResult:
    workspace_name = _plain_label(workspace_name)
    safe_name = html.escape(workspace_name, quote=True)
    workspace_url = _safe_workspace_url(dashboard_url or "https://app.pesaguard.co.ke/dashboard", fallback_path="/dashboard")
    safe_url = html.escape(workspace_url, quote=True)
    subject = "Your PesaGuard workspace is active"
    text = (
        f"{workspace_name} is active and ready for M-Pesa reconciliation in KES, with payment times "
        "shown in Africa/Nairobi.\n\n"
        "Use the dashboard's Get set up checklist to track organization profile, preferences, team "
        "access, integration, imports, and first reconciliation. These setup steps do not block "
        f"workspace access.\n\nOpen your workspace: {workspace_url}"
    )
    markup = _layout(
        "Your workspace is active",
        f'<p><strong>{safe_name}</strong> is ready for M-Pesa reconciliation in KES, with payment '
        "times shown in Africa/Nairobi.</p>"
        "<p>The dashboard's <strong>Get set up</strong> checklist tracks your organization profile, "
        "preferences, team access, integration, imports, and first reconciliation. These setup "
        "steps do not block workspace access.</p>"
        '<table role="presentation" cellspacing="0" cellpadding="0" border="0" '
        'style="border-collapse:collapse;"><tr><td align="center" bgcolor="#145c3d" '
        'style="background-color:#145c3d;border-radius:7px;">'
        f'<a href="{safe_url}" style="display:inline-block;padding:13px 20px;color:#ffffff;'
        'font-family:Arial,Helvetica,sans-serif;font-size:14px;font-weight:700;'
        'text-decoration:none;">Open your workspace progress</a></td></tr></table>',
        preheader="Your workspace is active and ready for M-Pesa reconciliation.",
        eyebrow="Workspace Activated",
    )
    return send_event_email(
        event=EmailEvent.WORKSPACE_ACTIVATED,
        to=to,
        subject=subject,
        text=text,
        markup=markup,
        idempotency_key=f"workspace-activated/{user_id}/{event_id}",
    )


def send_access_updated_email(
    *,
    to: str,
    organization_id: str,
    event_id: str,
    user_id: str,
    workspace_name: str,
    change: str,
    previous_role: str | None,
    new_role: str | None,
) -> MailResult:
    workspace_name = _plain_label(workspace_name)
    safe_name = html.escape(workspace_name, quote=True)
    role_names = {
        "owner": "Owner",
        "analyst": "Analyst",
        "auditor": "Auditor",
        "super-admin": "Super Admin",
    }
    if change == "role_changed":
        if not new_role or new_role not in role_names:
            raise ValueError("A supported new workspace role is required.")
        old_label = role_names.get(previous_role or "", "previous access")
        new_label = role_names[new_role]
        subject = "Your PesaGuard workspace role changed"
        detail = f"Your access to {workspace_name} changed from {old_label} to {new_label}."
        safe_detail = (
            f"Your access changed from <strong>{html.escape(old_label)}</strong> to "
            f"<strong>{html.escape(new_label)}</strong>."
        )
    elif change == "access_revoked":
        subject = "Your PesaGuard workspace access was removed"
        detail = f"Your access to {workspace_name} was removed."
        safe_detail = "Your access was removed."
    else:
        raise ValueError("Unsupported workspace access update.")
    text = f"{detail} Questions? Contact support@pesaguard.co.ke."
    markup = _layout(
        "Workspace access updated",
        f"<p>{safe_detail} Workspace: <strong>{safe_name}</strong>.</p>"
        '<p>If you have questions, contact '
        '<a href="mailto:support@pesaguard.co.ke" style="color:#145c3d;font-weight:700;">'
        "support@pesaguard.co.ke</a>.</p>",
        eyebrow="Workspace Access",
    )
    return send_event_email(
        event=EmailEvent.ACCESS_UPDATED,
        to=to,
        subject=subject,
        text=text,
        markup=markup,
        idempotency_key=f"access-updated/{organization_id}/{user_id}/{event_id}",
    )


def send_mpesa_source_alert_email(
    *,
    to: str,
    tenant_id: str,
    event_id: str,
    workspace_name: str,
    source_type: str,
    issue: str,
    dashboard_url: str,
) -> MailResult:
    issue_copy = {
        "credentials": "The connection details for your M-Pesa source need to be reviewed.",
        "sync": "Your M-Pesa source could not be checked. Review its connection details in your workspace.",
        "callback": "Your M-Pesa source needs attention before new payment updates can be received.",
    }.get(issue)
    if issue_copy is None or source_type not in {"Paybill", "Buy Goods Till"}:
        raise ValueError("Unsupported M-Pesa source alert.")
    workspace_name = _plain_label(workspace_name)
    safe_name = html.escape(workspace_name, quote=True)
    safe_source = html.escape(source_type, quote=True)
    workspace_url = _safe_workspace_url(dashboard_url or "https://app.pesaguard.co.ke/integrations", fallback_path="/integrations")
    safe_url = html.escape(workspace_url, quote=True)
    subject = "Your PesaGuard M-Pesa source needs attention"
    text = (
        f"{issue_copy} Review the {source_type} source for {workspace_name} in your workspace: "
        f"{workspace_url}"
    )
    markup = _layout(
        "Your M-Pesa source needs attention",
        f"<p>{html.escape(issue_copy)} Review the <strong>{safe_source}</strong> source for "
        f"<strong>{safe_name}</strong> in your workspace.</p>"
        f'<p><a href="{safe_url}" style="color:#145c3d;font-weight:700;">Review your M-Pesa source</a></p>',
        preheader="Review an M-Pesa source in your PesaGuard workspace.",
        eyebrow="M-Pesa Source",
    )
    return send_event_email(
        event=EmailEvent.MPESA_SOURCE_ALERT,
        to=to,
        subject=subject,
        text=text,
        markup=markup,
        idempotency_key=f"mpesa-source-alert/{tenant_id}/{event_id}",
    )


def send_reconciliation_digest_email(
    *,
    to: str,
    tenant_id: str,
    event_id: str,
    workspace_name: str,
    period_label: str,
    matched_count: int,
    unmatched_count: int,
    exception_count: int,
    dashboard_url: str,
) -> MailResult:
    counts = (matched_count, unmatched_count, exception_count)
    if any(not isinstance(value, int) or isinstance(value, bool) or value < 0 for value in counts):
        raise ValueError("Reconciliation digest counts must be non-negative integers.")
    period_label = _plain_label(period_label, limit=60)
    if not re.fullmatch(r"[A-Za-z0-9 ,:/-]{1,60}", period_label):
        raise ValueError("Reconciliation digest period label is invalid.")
    workspace_name = _plain_label(workspace_name)
    safe_name = html.escape(workspace_name, quote=True)
    safe_period = html.escape(period_label, quote=True)
    workspace_url = _safe_workspace_url(dashboard_url, fallback_path="/reconciliation")
    safe_url = html.escape(workspace_url, quote=True)
    subject = f"Your PesaGuard reconciliation summary for {period_label}"
    text = (
        f"Reconciliation summary for {workspace_name}, {period_label}:\n"
        f"Matched: {matched_count}\nUnmatched: {unmatched_count}\nExceptions: {exception_count}\n"
        f"The workspace uses KES, and payment times are shown in Africa/Nairobi. "
        f"Review the workspace: {workspace_url}"
    )
    markup = _layout(
        "Reconciliation summary",
        f'<p>For <strong>{safe_name}</strong> during <strong>{safe_period}</strong>:</p>'
        '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" '
        'style="width:100%;border-collapse:collapse;background-color:#f6faf7;">'
        f'<tr><td style="padding:10px 12px;color:#40584b;border-bottom:1px solid #dfeae3;">Matched</td>'
        f'<td align="right" style="padding:10px 12px;color:#173a2a;font-weight:700;border-bottom:1px solid #dfeae3;">{matched_count}</td></tr>'
        f'<tr><td style="padding:10px 12px;color:#40584b;border-bottom:1px solid #dfeae3;">Unmatched</td>'
        f'<td align="right" style="padding:10px 12px;color:#173a2a;font-weight:700;border-bottom:1px solid #dfeae3;">{unmatched_count}</td></tr>'
        f'<tr><td style="padding:10px 12px;color:#40584b;">Exceptions</td>'
        f'<td align="right" style="padding:10px 12px;color:#173a2a;font-weight:700;">{exception_count}</td></tr></table>'
        '<p style="margin:16px 0 0;color:#40584b;font-size:14px;line-height:1.6;">'
        "The workspace uses KES, and payment times are shown in Africa/Nairobi.</p>"
        f'<p><a href="{safe_url}" style="color:#145c3d;font-weight:700;">Review reconciliation</a></p>',
        preheader=f"Reconciliation summary for {period_label}.",
        eyebrow="Reconciliation Summary",
    )
    return send_event_email(
        event=EmailEvent.RECONCILIATION_DIGEST,
        to=to,
        subject=subject,
        text=text,
        markup=markup,
        idempotency_key=f"reconciliation-digest/{tenant_id}/{event_id}",
    )


def send_reconciliation_mismatch_email(
    *,
    to: str,
    tenant_id: str,
    event_id: str,
    transaction_reference: str,
    summary: str,
) -> MailResult:
    transaction_reference = _plain_label(transaction_reference, limit=120)
    safe_reference = html.escape(transaction_reference, quote=True)
    subject = "PesaGuard reconciliation mismatch detected"
    review_url = _safe_workspace_url("https://app.pesaguard.co.ke/reconciliation")
    text = (
        f"A payment needs review before reconciliation can be completed. "
        f"Payment reference: {transaction_reference}. Review reconciliation: {review_url}. "
        "Contact support if you need assistance."
    )
    markup = _layout(
        "A payment needs review",
        f"<p>A payment needs review before reconciliation can be completed. "
        f"Payment reference: <strong>{safe_reference}</strong>.</p>"
        f"{_email_action_button('Review reconciliation', review_url)}"
        '<p style="margin-top:18px;">If you need help, contact '
        '<a href="mailto:support@pesaguard.co.ke" style="color:#145c3d;font-weight:700;">'
        "support@pesaguard.co.ke</a>.</p>",
        eyebrow="Reconciliation Update",
    )
    del summary
    return send_event_email(
        event=EmailEvent.RECONCILIATION_MISMATCH,
        to=to,
        subject=subject,
        text=text,
        markup=markup,
        idempotency_key=f"reconciliation-mismatch/{tenant_id}/{event_id}",
    )


def send_webhook_failure_email(
    *,
    to: str,
    tenant_id: str,
    event_id: str,
    webhook_id: str,
    attempts: int,
    error_summary: str,
) -> MailResult:
    subject = "A PesaGuard connection needs attention"
    integrations_url = _safe_workspace_url(
        "https://app.pesaguard.co.ke/integrations",
        fallback_path="/integrations",
    )
    text = (
        "One of your connected services could not receive an update. Review the connection "
        f"in your PesaGuard integrations: {integrations_url}. "
        "Contact support@pesaguard.co.ke if you need help."
    )
    markup = _layout(
        "A connection needs attention",
        "<p>One of your connected services could not receive an update.</p>"
        f"{_email_action_button('Review integrations', integrations_url)}"
        '<p style="margin-top:18px;">If you need help, contact '
        '<a href="mailto:support@pesaguard.co.ke" style="color:#145c3d;font-weight:700;">'
        "support@pesaguard.co.ke</a>.</p>",
        eyebrow="Workspace Update",
    )
    del webhook_id, attempts, error_summary
    return send_event_email(
        event=EmailEvent.WEBHOOK_FAILURE,
        to=to,
        subject=subject,
        text=text,
        markup=markup,
        idempotency_key=f"webhook-failure/{tenant_id}/{event_id}",
    )


def send_billing_event_email(
    *,
    to: str,
    tenant_id: str,
    event_id: str,
    event_name: str,
    summary: str,
) -> MailResult:
    subject = "A billing update from PesaGuard"
    text = "There is a billing update for your PesaGuard account. Contact support if you have questions."
    markup = _layout(
        "Billing update",
        '<p>There is a billing update for your PesaGuard account.</p>'
        '<p>Contact <a href="mailto:support@pesaguard.co.ke" '
        'style="color:#145c3d;font-weight:700;">support@pesaguard.co.ke</a> if you have questions.</p>',
        eyebrow="Billing Update",
    )
    del event_name, summary
    return send_event_email(
        event=EmailEvent.BILLING_EVENT,
        to=to,
        subject=subject,
        text=text,
        markup=markup,
        idempotency_key=f"billing-event/{tenant_id}/{event_id}",
    )


def _validate_template_payload(payload: Mapping[str, object]) -> EmailTemplateKey:
    if not isinstance(payload, Mapping):
        raise TypeError("Email template payload must be a mapping.")
    try:
        key = EmailTemplateKey(payload.get("template"))
    except (TypeError, ValueError):
        raise ValueError("Unknown email template.") from None
    definition = EMAIL_TEMPLATE_REGISTRY[key]
    variants = definition.required_field_variants
    if key is EmailTemplateKey.PASSWORD_RESET:
        method = payload.get("method")
        variants = (variants[0],) if method == "link" else (variants[1],) if method == "code" else ()
    if not variants or not any(fields.issubset(payload.keys()) for fields in variants):
        raise ValueError(f"The {key.value} email payload is missing required fields.")
    allowed_fields = set().union(*variants)
    if set(payload.keys()) - allowed_fields:
        raise ValueError(f"The {key.value} email payload contains unsupported fields.")
    return key


def _template_string(payload: Mapping[str, object], name: str) -> str:
    value = payload.get(name)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Email template field {name} must be a non-empty string.")
    return value


def _template_optional_string(payload: Mapping[str, object], name: str) -> str | None:
    value = payload.get(name)
    if value is not None and not isinstance(value, str):
        raise ValueError(f"Email template field {name} must be a string or null.")
    return value


def _template_integer(payload: Mapping[str, object], name: str, *, minimum: int = 0) -> int:
    value = payload.get(name)
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
        raise ValueError(f"Email template field {name} must be an integer of at least {minimum}.")
    return value


def dispatch_email_template(payload: EmailTemplatePayload) -> MailResult:
    """Validate a catalog payload and dispatch through the shared mail transports."""
    key = _validate_template_payload(payload)
    to = _template_string(payload, "to")
    if key is EmailTemplateKey.VERIFICATION_CODE:
        return send_verification_otp_email(
            to=to,
            code=_template_string(payload, "code"),
            expires_in_minutes=_template_integer(payload, "expires_in_minutes", minimum=1),
            user_id=_template_string(payload, "user_id"),
            otp_window_id=_template_string(payload, "otp_window_id"),
        )
    if key is EmailTemplateKey.WELCOME:
        return send_welcome_onboarding_email(
            to=to,
            dashboard_url=_template_string(payload, "dashboard_url"),
            user_id=_template_string(payload, "user_id"),
            full_name=_template_string(payload, "display_name"),
        )
    if key is EmailTemplateKey.PASSWORD_RESET:
        method = _template_string(payload, "method")
        if method == "link":
            return send_password_reset_email(
                to=to,
                reset_url=_template_string(payload, "reset_url"),
                user_id=_template_string(payload, "user_id"),
                reset_id=_template_string(payload, "reset_id"),
                expires_in_minutes=_template_integer(payload, "expires_in_minutes", minimum=1),
            )
        if method == "code":
            return send_password_reset_otp_email(
                to=to,
                code=_template_string(payload, "code"),
                expires_in_minutes=_template_integer(payload, "expires_in_minutes", minimum=1),
                user_id=_template_string(payload, "user_id"),
                otp_window_id=_template_string(payload, "otp_window_id"),
            )
        raise ValueError("Password reset method must be link or code.")
    if key is EmailTemplateKey.PASSWORD_CHANGED:
        return send_password_changed_email(
            to=to,
            user_id=_template_string(payload, "user_id"),
            event_id=_template_string(payload, "event_id"),
        )
    if key is EmailTemplateKey.SECURITY_ALERT:
        return send_security_alert_email(
            to=to,
            user_id=_template_string(payload, "user_id"),
            event_id=_template_string(payload, "event_id"),
            alert_type=_template_string(payload, "alert_type"),
        )
    if key is EmailTemplateKey.ONBOARDING_SAVED_REMINDER:
        return send_onboarding_saved_reminder_email(
            to=to,
            user_id=_template_string(payload, "user_id"),
            event_id=_template_string(payload, "event_id"),
            workspace_name=_template_string(payload, "workspace_name"),
            dashboard_url=_template_string(payload, "dashboard_url"),
        )
    if key is EmailTemplateKey.VERIFICATION_STATUS:
        return send_org_verification_status_email(
            to=to,
            organization_id=_template_string(payload, "organization_id"),
            event_id=_template_string(payload, "event_id"),
            organization_name=_template_string(payload, "organization_name"),
            status=_template_string(payload, "status"),
            details="",
            dashboard_url=_template_string(payload, "dashboard_url"),
        )
    if key is EmailTemplateKey.WORKSPACE_ACTIVATED:
        return send_workspace_activated_email(
            to=to,
            user_id=_template_string(payload, "user_id"),
            event_id=_template_string(payload, "event_id"),
            workspace_name=_template_string(payload, "workspace_name"),
            dashboard_url=_template_string(payload, "dashboard_url"),
        )
    if key is EmailTemplateKey.TEAM_INVITE:
        return send_team_invite_email(
            to=to,
            invitation_id=_template_string(payload, "invitation_id"),
            organization_id=_template_string(payload, "organization_id"),
            workspace_name=_template_string(payload, "workspace_name"),
            invited_by=_template_string(payload, "invited_by"),
            role=_template_string(payload, "role"),
            invite_url=_template_string(payload, "invite_url"),
            expires_in_days=_template_integer(payload, "expires_in_days", minimum=1),
            invitee_name=payload.get("invitee_name") or None,
        )
    if key is EmailTemplateKey.ACCESS_UPDATED:
        return send_access_updated_email(
            to=to,
            organization_id=_template_string(payload, "organization_id"),
            event_id=_template_string(payload, "event_id"),
            user_id=_template_string(payload, "user_id"),
            workspace_name=_template_string(payload, "workspace_name"),
            change=_template_string(payload, "change"),
            previous_role=_template_optional_string(payload, "previous_role"),
            new_role=_template_optional_string(payload, "new_role"),
        )
    if key is EmailTemplateKey.MPESA_SOURCE_ALERT:
        return send_mpesa_source_alert_email(
            to=to,
            tenant_id=_template_string(payload, "tenant_id"),
            event_id=_template_string(payload, "event_id"),
            workspace_name=_template_string(payload, "workspace_name"),
            source_type=_template_string(payload, "source_type"),
            issue=_template_string(payload, "issue"),
            dashboard_url=_template_string(payload, "dashboard_url"),
        )
    if key is EmailTemplateKey.RECONCILIATION_DIGEST:
        return send_reconciliation_digest_email(
            to=to,
            tenant_id=_template_string(payload, "tenant_id"),
            event_id=_template_string(payload, "event_id"),
            workspace_name=_template_string(payload, "workspace_name"),
            period_label=_template_string(payload, "period_label"),
            matched_count=_template_integer(payload, "matched_count"),
            unmatched_count=_template_integer(payload, "unmatched_count"),
            exception_count=_template_integer(payload, "exception_count"),
            dashboard_url=_template_string(payload, "dashboard_url"),
        )
    raise ValueError("Email template dispatcher is not configured.")
