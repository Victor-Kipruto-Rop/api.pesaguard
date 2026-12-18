from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from decimal import Decimal
from typing import TYPE_CHECKING
from urllib.parse import parse_qs, urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .admin_email_copy import ADMIN_ACCOUNT_EMAIL_COPY
from .email_catalog_design import (
    ONBOARDING_TEMPLATE_KEYS as _ONBOARDING_EMAIL_KEYS,
    render_email_catalog_text,
    render_email_catalog_document,
)
from .core.enums import CommunicationChannel, CommunicationPriority
from .core.interfaces import NotificationRequest
from .email_catalog_spec import EMAIL_CONTENT_SPECS, SPEC_VERSION
from .models import CommunicationNotification, CommunicationPreference
from pesaguard.modules.identity.auth_rbac import AuthRBAC
from .urls import admin_account_entry_url, admin_forgot_password_url, admin_url, api_url, app_url, is_url_for, public_url, status_url

if TYPE_CHECKING:
    from pesaguard_backend_pipeline.models import UserAccount


@dataclass(frozen=True)
class EmailTemplate:
    key: str
    title: str
    category: str
    audience: str
    schedule: str
    action_path: str
    sender_event: str
    requires_opt_in: bool = False
    secure_existing_flow: bool = False
    feature_gate: str | None = None


_ROWS = """
email_verification|Verify your email address|account|New user|Immediately after registration|/onboarding|EMAIL_VERIFY|secure
email_verification_reminder|Email verification reminder|account|Unverified user|Configured reminder schedule|/onboarding|EMAIL_VERIFY|secure
password_reset|Password reset|account|Account email|Immediately after a valid request|/dashboard|PASSWORD_RESET_OTP|secure
password_changed|Password changed confirmation|account|Account owner|Immediately after a successful change|/dashboard|PASSWORD_CHANGED|
new_device_sign_in|New device sign-in alert|account|Account owner|After a materially new sign-in|/dashboard|NEW_LOGIN_DETECTED|
suspicious_sign_in|Suspicious sign-in alert|account|Account owner|Immediately after detection|/dashboard|NEW_LOGIN_DETECTED|
mfa_enabled|Multi-factor authentication enabled|account|Account owner|Immediately after activation|/dashboard|CREDENTIALS_CHANGED|
mfa_disabled|Multi-factor authentication disabled|account|Account owner|Immediately after deactivation|/dashboard|CREDENTIALS_CHANGED|
account_email_changed|Account email changed|account|Old and new addresses as appropriate|Immediately after the change|/dashboard|CREDENTIALS_CHANGED|secure
account_suspended|Account suspended|account|Affected user|After suspension is committed|/dashboard|SYSTEM_ALERT|
account_restored|Account restored|account|Affected user|After restoration is committed|/dashboard|SYSTEM_ALERT|
invitation_received|Organization invitation|onboarding|Invited user|Immediately after invitation creation|/onboarding|TEAM_INVITE_SENT|secure
invitation_accepted|Invitation accepted|onboarding|Inviter and relevant organization admins|After membership is created|/dashboard|TEAM_INVITE_SENT|
invitation_expiring|Invitation expiring soon|onboarding|Invited user|Before expiry according to policy|/onboarding|TEAM_INVITE_SENT|secure
invitation_expired|Invitation expired|onboarding|Invited user|When a pending invitation expires|/invite-expired|TEAM_INVITE_SENT|
assisted_onboarding_request_received|Assisted onboarding request received|onboarding|Founder/Admin operations|Immediately|/onboarding|ONBOARDING_APPLICATION_SUBMITTED|
assisted_onboarding_confirmation|Assisted onboarding confirmation|onboarding|Requester|Immediately after submission|/onboarding|ONBOARDING_APPLICATION_SUBMITTED|
organization_application_submitted|Organization application submitted|onboarding|Organization owner and Founder/Admin|Immediately|/applications/submitted|ONBOARDING_APPLICATION_SUBMITTED|
organization_application_under_review|Organization application under review|onboarding|Organization owner|When review begins|/onboarding|ORG_VERIFICATION_STATUS|
document_uploaded_confirmation|Document uploaded|onboarding|Uploader|After successful upload|/onboarding|ORG_VERIFICATION_STATUS|
document_rejected|Document rejected|onboarding|Organization owner/admin|Immediately after rejection|/onboarding|ORG_VERIFICATION_STATUS|
additional_information_required|Additional information required|onboarding|Organization owner/admin|Immediately after the request|/onboarding|ORG_VERIFICATION_STATUS|
organization_application_approved|Organization application approved|onboarding|Organization owner/admin|Immediately after approval|/onboarding|ORG_VERIFICATION_STATUS|
organization_application_rejected|Organization application rejected|onboarding|Organization owner/admin|After the decision|/onboarding|ORG_VERIFICATION_STATUS|
organization_provisioning_started|Organization provisioning started|onboarding|Organization owner/admin|When provisioning is asynchronous or delayed|/onboarding|ORG_VERIFICATION_STATUS|
organization_provisioned_successfully|Organization workspace is ready|onboarding|Organization owner/admin|Immediately after successful provisioning|/dashboard|WORKSPACE_ACTIVATED|
organization_provisioning_failed|Organization provisioning failed|operations|Founder/Admin operations|Immediately after terminal failure|/onboarding|SYSTEM_ALERT|
organization_status_changed|Organization status changed|onboarding|Organization owner/admin|After a material status change|/dashboard|ORG_VERIFICATION_STATUS|
mpesa_configuration_saved|M-Pesa configuration saved|integration|Configuring administrator|After configuration is saved|/dashboard|MPESA_SOURCE_ALERT|
mpesa_configuration_validation_failed|M-Pesa configuration validation failed|integration|Integration administrator|After validation failure|/dashboard|MPESA_SOURCE_ALERT|
mpesa_connection_established|M-Pesa connection established|integration|Integration administrators|After successful validation|/dashboard|MPESA_SOURCE_ALERT|
mpesa_connection_degraded|M-Pesa connection degraded|integration|Integration administrators and operations|After sustained degradation|/dashboard|MPESA_SOURCE_ALERT|
mpesa_connection_recovered|M-Pesa connection recovered|integration|Integration administrators and operations|After recovery is verified|/dashboard|MPESA_SOURCE_ALERT|
mpesa_callback_authentication_failure|M-Pesa callback authentication failures|integration|Integration administrators and operations|After configured failure threshold|/dashboard|MPESA_SOURCE_ALERT|
mpesa_callback_backlog_alert|M-Pesa callback backlog alert|integration|Operations and affected organization admins|When a threshold is sustained|/dashboard|MPESA_SOURCE_ALERT|
mpesa_credential_expiry_warning|M-Pesa credential expiry warning|integration|Integration administrators|Before known expiry|/dashboard|MPESA_SOURCE_ALERT|optin
data_upload_received|Data upload received|data|Uploader|After upload acceptance|/dashboard|SYSTEM_ALERT|
data_validation_completed|Data validation completed|data|Uploader and configured data administrators|After validation|/dashboard|SYSTEM_ALERT|
data_upload_rejected|Data upload rejected|data|Uploader|Immediately after rejection|/dashboard|SYSTEM_ALERT|
data_import_completed|Data import completed|data|Uploader and data administrators|After successful import|/dashboard|SYSTEM_ALERT|
data_import_failed|Data import failed|data|Uploader, data administrators and operations when systemic|After terminal failure|/dashboard|SYSTEM_ALERT|
data_quality_threshold_breached|Data quality threshold breached|data|Data administrators|When the configured threshold is breached|/dashboard|SYSTEM_ALERT|
data_source_stale|Data source is stale|data|Data/reconciliation administrators|After the freshness threshold is exceeded|/dashboard|SYSTEM_ALERT|
data_retention_deletion_notice|Data retention or deletion notice|data|Relevant organization administrators|According to retention policy|/dashboard|SYSTEM_ALERT|optin
reconciliation_run_started|Reconciliation run started|reconciliation|Requester and configured finance administrators|Only for configured long-running workflows|/reconciliation|RECONCILIATION_REPORT|optin
reconciliation_completed|Reconciliation completed|reconciliation|Requester and configured finance/reconciliation administrators|After successful completion when configured|/reconciliation|RECONCILIATION_REPORT|optin
reconciliation_failed|Reconciliation failed|reconciliation|Requester and reconciliation administrators|Immediately after terminal failure|/reconciliation|RECONCILIATION_REPORT|
reconciliation_exception_threshold_exceeded|Reconciliation exception threshold exceeded|reconciliation|Finance/reconciliation administrators|When a configured threshold is exceeded|/reconciliation|RECONCILIATION_MISMATCH|
unresolved_exceptions_alert|Unresolved reconciliation exceptions|reconciliation|Assigned owners and escalation recipients|At configured ageing intervals|/reconciliation|RECONCILIATION_MISMATCH|
reconciliation_backlog_alert|Reconciliation backlog alert|operations|Founder/Admin operations and affected organization administrators|When sustained backlog is detected|/reconciliation|SYSTEM_ALERT|
daily_reconciliation_summary|Daily reconciliation summary|digest|Opted-in finance/reconciliation users|Daily, according to user preference|/reconciliation|RECONCILIATION_DIGEST|optin
weekly_reconciliation_summary|Weekly reconciliation summary|digest|Opted-in organization administrators and finance leads|Weekly, according to user preference|/reconciliation|RECONCILIATION_DIGEST|optin
high_priority_risk_alert|High-priority risk alert|risk|Authorized risk investigators|Immediately after detection|/app/risk/alerts|SYSTEM_ALERT|
investigation_case_created|Investigation case created|risk|Investigation team|After case creation|/dashboard|SYSTEM_ALERT|
investigation_case_assigned|Investigation case assigned|risk|Assigned investigator|Immediately after assignment|/dashboard|SYSTEM_ALERT|
investigation_case_reassigned|Investigation case reassigned|risk|New assignee and relevant previous assignee|After reassignment|/dashboard|SYSTEM_ALERT|
investigation_case_escalated|Investigation case escalated|risk|Team lead and assigned investigator|After escalation|/dashboard|SYSTEM_ALERT|
investigation_case_updated|Investigation case updated|risk|Assigned investigator and subscribers|For significant updates|/dashboard|SYSTEM_ALERT|
investigation_case_resolved|Investigation case resolved|risk|Assigned investigator and relevant subscribers|After resolution|/dashboard|SYSTEM_ALERT|
risk_rule_changed|Risk rule changed|risk|Risk administrators and configured audit recipients|After the change|/dashboard|SYSTEM_ALERT|
report_generation_completed|Report is ready|reporting|Report requester|When the report is ready|/dashboard|SYSTEM_ALERT|
report_generation_failed|Report generation failed|reporting|Report requester|After terminal failure|/dashboard|SYSTEM_ALERT|
export_ready|Export is ready|reporting|Requester|When the export is ready|/dashboard|SYSTEM_ALERT|
export_expired|Export link expired|reporting|Requester|When the link expires|/dashboard|SYSTEM_ALERT|
export_generation_failed|Export generation failed|reporting|Requester|After terminal failure|/dashboard|SYSTEM_ALERT|
plan_changed|Subscription plan changed|billing|Billing contact and organization owner|After the plan change|/dashboard|BILLING_EVENT|feature
usage_approaching_limit|Usage is approaching its limit|billing|Organization owner/admin|At a configured warning threshold|/dashboard|BILLING_EVENT|feature
usage_limit_reached|Usage limit reached|billing|Organization owner/admin|When the limit is reached|/dashboard|BILLING_EVENT|feature
invoice_issued|Invoice issued|billing|Billing contact|After invoice finalization|/dashboard|BILLING_EVENT|feature
payment_receipt|Payment receipt|billing|Billing contact|After confirmed provider payment|/dashboard|BILLING_EVENT|feature
payment_failed|Billing payment failed|billing|Billing contact and organization owner|After terminal payment failure|/dashboard|BILLING_EVENT|feature
subscription_suspended|Subscription suspended|billing|Organization owner|After suspension|/dashboard|BILLING_EVENT|feature
subscription_restored|Subscription restored|billing|Organization owner|After restoration|/dashboard|BILLING_EVENT|feature
support_request_received|Support request received|support|Requester and Founder/Admin support inbox|Immediately|/dashboard|SYSTEM_ALERT|
support_request_assigned|Support request assigned|support|Assigned support staff|After assignment|/dashboard|SYSTEM_ALERT|
support_request_updated|Support request updated|support|Requester|After a meaningful update|/dashboard|SYSTEM_ALERT|
support_request_resolved|Support request resolved|support|Requester|After resolution|/dashboard|SYSTEM_ALERT|
scheduled_maintenance_announcement|Scheduled maintenance|support|Affected organization administrators|In advance of approved maintenance|/dashboard|SYSTEM_ALERT|optin
service_incident_opened|Service incident opened|support|Affected organizations and operations|After incident declaration|/dashboard|SYSTEM_ALERT|
service_incident_update|Service incident update|support|Affected organizations|After a material status or impact change|/dashboard|SYSTEM_ALERT|
service_incident_resolved|Service incident resolved|support|Affected organizations|After recovery is verified|/dashboard|SYSTEM_ALERT|
new_organization_submission|New organization submission|operations|Founder/Admin operations|Immediately|/onboarding|SYSTEM_ALERT|
new_assisted_onboarding_request|New assisted onboarding request|operations|Founder/Admin operations|Immediately|/onboarding|SYSTEM_ALERT|
documents_awaiting_review|Documents awaiting review|operations|Founder/Admin operations|When documents are ready for review|/onboarding|SYSTEM_ALERT|
organization_awaiting_approval|Organization awaiting approval|operations|Founder/Admin operations|Immediately after verification is complete|/onboarding|SYSTEM_ALERT|
provisioning_failure|Provisioning failure|operations|Founder/Admin operations|Immediately after failure|/onboarding|SYSTEM_ALERT|
mpesa_integration_incident|M-Pesa integration incident|operations|Founder/Admin operations|When a systemic incident is declared|/dashboard|SYSTEM_ALERT|
data_pipeline_failure|Data pipeline failure|operations|Founder/Admin operations|After terminal pipeline failure|/dashboard|SYSTEM_ALERT|
reconciliation_worker_failure|Reconciliation worker failure|operations|Founder/Admin operations|After the configured failure threshold|/reconciliation|SYSTEM_ALERT|
email_delivery_failure|Repeated email delivery failure|operations|Founder/Admin operations|After the configured failure threshold|/dashboard|SYSTEM_ALERT|
platform_security_alert|Platform security alert|operations|Authorized security administrators|Immediately after a high-confidence event|/dashboard|SYSTEM_ALERT|
daily_platform_operations_digest|Daily platform operations digest|digest|Founder/Admin operations|Daily, according to schedule|/dashboard|SYSTEM_ALERT|optin
organization_application_withdrawn|Application canceled|onboarding|Organization owner/admin|Immediately after withdrawal|/onboarding|ORG_VERIFICATION_STATUS|
application_withdrawal_admin_notice|Application withdrawal requires review queue update|operations|Super Admin|Immediately after application withdrawal|/onboarding|SYSTEM_ALERT|
"""

_TEMPLATES: dict[str, EmailTemplate] = {}
for _number, _line in enumerate(_ROWS.strip().splitlines(), start=1):
    _key, _title, _category, _audience, _schedule, _path, _sender, *_flags = _line.split("|")
    if _key in _TEMPLATES:
        raise RuntimeError(f"Duplicate email catalog key: {_key}")
    if _key not in EMAIL_CONTENT_SPECS or EMAIL_CONTENT_SPECS[_key].number != _number:
        raise RuntimeError(f"Email specification order does not match catalog key: {_key}")
    _flags = _flags[0] if _flags else ""
    _TEMPLATES[_key] = EmailTemplate(
        key=_key,
        title=_title,
        category=_category,
        audience=_audience,
        schedule=_schedule,
        action_path=_path,
        sender_event=_sender,
        requires_opt_in=_flags == "optin",
        secure_existing_flow=_flags == "secure",
        feature_gate="billing" if _flags == "feature" else None,
    )

EMAIL_CATALOG: dict[str, EmailTemplate] = _TEMPLATES
_EVENT_REFERENCE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
_SUBJECT_VARIABLE = re.compile(r"\{\{([a-z][a-z0-9_]*)\}\}")
_PUBLIC_STATUS_CATALOG_ACTIONS = {
    "scheduled_maintenance_announcement": "/maintenance.html",
    "service_incident_opened": "/incidents.html",
    "service_incident_update": "/incidents.html",
    "service_incident_resolved": "/incidents.html",
}
_PUBLIC_SUPPORT_CATALOG_ACTIONS = {
    "support_request_assigned": ("admin.pesaguard.co.ke", "/contact-inbox"),
}
_SECURITY_IN_APP_COPY = {
    "high_priority_risk_alert": (
        "Risk signal requires review",
        "A configured risk rule matched activity. Review the signal; it is not a confirmed fraud finding.",
    ),
    "password_changed": (
        "Password changed",
        "Your account password was changed. If you did not make this change, review your account security.",
    ),
    "new_device_sign_in": (
        "New device sign-in",
        "A sign-in from a new device was recorded. Review your active sessions if you do not recognize it.",
    ),
    "suspicious_sign_in": (
        "Sign-in security alert",
        "A sign-in risk alert was recorded. Review your account activity and secure your account if needed.",
    ),
    "mfa_enabled": (
        "Multi-factor authentication enabled",
        "Multi-factor authentication is now enabled for your account.",
    ),
    "mfa_disabled": (
        "Multi-factor authentication disabled",
        "Multi-factor authentication was disabled. Review your security settings if you did not authorize this.",
    ),
    "account_email_changed": (
        "Account email changed",
        "Your account email address was changed. Review your account security if you did not authorize this.",
    ),
    "account_suspended": (
        "Account suspended",
        "Your PesaGuard account access was suspended. Contact support if you believe this is an error.",
    ),
    "account_restored": (
        "Account restored",
        "Your PesaGuard account access has been restored. Sign in and review your recent account activity.",
    ),
    "invitation_accepted": (
        "Organization invitation accepted",
        "An organization invitation was accepted. Review your organization team.",
    ),
    "invitation_expired": (
        "Organization invitation expired",
        "The organization invitation link expired. Ask the workspace administrator to send a new invitation.",
    ),
}
_ADMIN_CATALOG_ACTIONS = {
    "assisted_onboarding_request_received": (
        "/onboarding/access-requests",
        "reference",
        re.compile(r"^PG-ASSIST-\d{4}-[A-F0-9]{10}$"),
    ),
    "new_organization_submission": (
        "/onboarding/access-requests",
        "reference",
        re.compile(r"^PG-ASSIST-\d{4}-[A-F0-9]{10}$"),
    ),
    "new_assisted_onboarding_request": (
        "/onboarding/access-requests",
        "reference",
        re.compile(r"^PG-ASSIST-\d{4}-[A-F0-9]{10}$"),
    ),
    "documents_awaiting_review": (
        "/onboarding/evidence",
        "review",
        re.compile(r"^verification$"),
    ),
    "organization_awaiting_approval": (
        "/onboarding",
        "reference",
        re.compile(r"^PG-[A-Z0-9-]{8,40}$"),
    ),
    "application_withdrawal_admin_notice": (
        "/onboarding",
        "reference",
        re.compile(r"^PG-[A-Z0-9-]{8,40}$"),
    ),
    "organization_provisioning_failed": (
        "/onboarding",
        "reference",
        re.compile(r"^PG-[A-Z0-9-]{8,40}$"),
    ),
}
_PUBLIC_STATUS_CATALOG_EVENTS = {
    "maintenance_scheduled": ("scheduled_maintenance_announcement", "maintenance"),
    "incident_opened": ("service_incident_opened", "incidents"),
    "incident_update": ("service_incident_update", "incidents"),
    "incident_resolved": ("service_incident_resolved", "incidents"),
}
_DETAIL_GLOBAL_ALIASES = {
    "account_email": "recipient_email",
    "account_email_address": "recipient_email",
    "account_owner_s_name": "recipient_name",
    "activation_timestamp": "event_timestamp",
    "approval_timestamp": "event_timestamp",
    "change_timestamp": "event_timestamp",
    "completion_timestamp": "event_timestamp",
    "configuration_timestamp": "event_timestamp",
    "creation_timestamp": "event_timestamp",
    "current_year": "current_year",
    "dashboard_link": "dashboard_url",
    "dashboard_url": "dashboard_url",
    "declaration_timestamp": "event_timestamp",
    "detection_timestamp": "event_timestamp",
    "event_id": "event_id",
    "event_timestamp": "event_timestamp",
    "event_timezone": "event_timezone",
    "failure_timestamp": "event_timestamp",
    "help_center_url": "help_center_url",
    "organization_id": "organization_id",
    "organization_name": "organization_name",
    "recipient_email": "recipient_email",
    "recipient_s_name": "recipient_name",
    "reference_id": "reference_id",
    "request_timestamp": "event_timestamp",
    "requester_name": "recipient_name",
    "requester_s_name": "recipient_name",
    "restoration_timestamp": "event_timestamp",
    "sign_in_timestamp": "event_timestamp",
    "submission_timestamp": "event_timestamp",
    "support_link": "support_url",
    "support_tracking_link": "support_url",
    "support_url": "support_url",
    "timestamp": "event_timestamp",
    "upload_timestamp": "event_timestamp",
    "validation_timestamp": "event_timestamp",
    "company_name": "company_name",
}
_PROTECTED_DETAIL_GLOBALS = {
    "company_name",
    "current_year",
    "dashboard_url",
    "event_id",
    "help_center_url",
    "recipient_email",
    "recipient_name",
    "support_url",
}


@dataclass(frozen=True)
class RenderedCatalogEmail:
    subject: str
    text: str
    html: str
    sender_event: str


def _validated_assisted_tracking_action_url(supplied: str) -> str:
    try:
        parsed = urlsplit(supplied.strip())
        query = parse_qs(parsed.query, keep_blank_values=True, strict_parsing=True)
        fragment = parse_qs(parsed.fragment, keep_blank_values=True, strict_parsing=True)
    except (AttributeError, TypeError, ValueError):
        raise ValueError("action_url must be a trusted PesaGuard HTTPS URL.") from None

    if (
        not is_url_for("public", supplied)
        or parsed.path != "/assisted-onboarding/track"
        or set(query) != {"reference"}
        or len(query["reference"]) != 1
        or re.fullmatch(r"PG-ASSIST-\d{4}-[A-F0-9]{10}", query["reference"][0]) is None
        or set(fragment) != {"token"}
        or len(fragment["token"]) != 1
        or re.fullmatch(r"[a-f0-9]{64}", fragment["token"][0]) is None
    ):
        raise ValueError("action_url must be a trusted PesaGuard HTTPS URL.")

    return public_url(
        "/assisted-onboarding/track",
        query={"reference": query["reference"][0]},
        fragment={"token": fragment["token"][0]},
    )


def _action_url(
    template: EmailTemplate,
    supplied: str | None,
    *,
    preview_only: bool = False,
) -> str:
    if preview_only:
        if supplied is not None:
            raise ValueError("Preview action URLs are generated from reserved example domains.")
        return f"https://example.invalid/email-preview/{template.key}"

    if (
        template.key in {
            "assisted_onboarding_confirmation",
            "organization_application_submitted",
        }
        and supplied is not None
    ):
        try:
            candidate = urlsplit(supplied.strip())
        except (AttributeError, TypeError, ValueError):
            raise ValueError("action_url must be a trusted PesaGuard HTTPS URL.") from None
        if candidate.path.endswith("/assisted-onboarding/track"):
            return _validated_assisted_tracking_action_url(supplied)

    admin_action = _ADMIN_CATALOG_ACTIONS.get(template.key)
    if admin_action is not None:
        path, query_key, query_value_pattern = admin_action
        expected = admin_url(path)
        if supplied is None:
            if query_key == "review":
                return admin_url(path, query={"review": "verification"})
            return expected
        try:
            parsed = urlsplit(supplied.strip())
        except ValueError:
            raise ValueError("action_url must be a trusted PesaGuard HTTPS URL.") from None
        if (
            not is_url_for("admin", supplied, allow_fragment=False)
            or parsed.path != urlsplit(expected).path
            or parsed.fragment
        ):
            raise ValueError("action_url must be a trusted PesaGuard HTTPS URL.")
        try:
            query = parse_qs(parsed.query, keep_blank_values=True, strict_parsing=True)
        except ValueError:
            raise ValueError("action_url must be a trusted PesaGuard HTTPS URL.") from None
        if query_key == "review":
            valid_query = query == {"review": ["verification"]}
        else:
            values = query.get(query_key, [])
            valid_query = (
                set(query) == {query_key}
                and len(values) == 1
                and query_value_pattern.fullmatch(values[0]) is not None
            )
        if not valid_query:
            raise ValueError("action_url must be a trusted PesaGuard HTTPS URL.")
        return (
            admin_url(path, query={query_key: values[0]})
            if query_key != "review"
            else admin_url(path, query={"review": "verification"})
        )
    support_action = _PUBLIC_SUPPORT_CATALOG_ACTIONS.get(template.key)
    if support_action is not None:
        host, path = support_action
        target = "admin" if host == "admin.pesaguard.co.ke" else "public"
        expected = admin_url(path) if target == "admin" else public_url(path)
        if supplied is None:
            return expected
        try:
            parsed = urlsplit(supplied.strip())
        except ValueError:
            raise ValueError("action_url must be a trusted PesaGuard HTTPS URL.") from None
        if (
            is_url_for(target, supplied, allow_query=False, allow_fragment=False)
            and parsed.username is None
            and parsed.password is None
            and parsed.path == path
            and not parsed.query
            and not parsed.fragment
        ):
            return expected
        raise ValueError("action_url must be a trusted PesaGuard HTTPS URL.")
    status_path = _PUBLIC_STATUS_CATALOG_ACTIONS.get(template.key)
    if status_path is not None:
        expected = status_url(status_path)
        if supplied is None:
            return expected
        try:
            parsed = urlsplit(supplied.strip())
        except ValueError:
            raise ValueError("action_url must be a trusted PesaGuard HTTPS URL.") from None
        if (
            is_url_for("status", supplied, allow_query=False, allow_fragment=False)
            and parsed.username is None
            and parsed.password is None
            and parsed.path == status_path
            and not parsed.query
            and not parsed.fragment
        ):
            return expected
        raise ValueError("action_url must be a trusted PesaGuard HTTPS URL.")
    if template.key == "password_changed" and supplied is not None and is_url_for(
        "admin", supplied, allow_query=False, allow_fragment=False,
    ):
        expected_admin = admin_forgot_password_url()
        if supplied == expected_admin:
            return expected_admin
        raise ValueError("Admin password-change emails require the Admin recovery page.")
    expected = app_url(template.action_path)
    if supplied is None:
        return expected
    if not isinstance(supplied, str):
        raise ValueError("action_url must be a trusted PesaGuard HTTPS URL.")
    try:
        parsed = urlsplit(supplied.strip())
    except ValueError:
        raise ValueError("action_url must be a trusted PesaGuard HTTPS URL.") from None
    if (
        is_url_for("app", supplied, allow_query=False, allow_fragment=False)
        and parsed.username is None
        and parsed.password is None
        and parsed.path == template.action_path
        and not parsed.query
        and not parsed.fragment
    ):
        return expected
    raise ValueError("action_url must be a trusted PesaGuard HTTPS URL.")


def catalog_admin_action_url(key: str, *, reference: str | None = None) -> str:
    action = _ADMIN_CATALOG_ACTIONS.get(key)
    if action is None:
        raise ValueError("This email catalog event has no admin action route.")
    path, query_key, query_value_pattern = action
    expected = admin_url(path)
    if query_key == "review":
        if reference is not None:
            raise ValueError("This admin action route does not accept a reference.")
        return admin_url(path, query={"review": "verification"})
    if reference is None:
        return expected
    if query_value_pattern.fullmatch(reference) is None:
        raise ValueError("The admin action reference is invalid.")
    return admin_url(path, query={query_key: reference})


def _safe_value(value: object, *, field_name: str) -> str:
    is_timestamp = field_name == "timestamp" or field_name == "event_timestamp" or field_name.endswith("_timestamp")
    if is_timestamp and not isinstance(value, (datetime, str)):
        raise ValueError(f"{field_name} must be a timezone-aware timestamp.")
    if isinstance(value, bool):
        rendered = "Yes" if value else "No"
    elif isinstance(value, int):
        rendered = str(value)
    elif isinstance(value, Decimal):
        rendered = format(value, "f")
    elif isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError(f"{field_name} must be a timezone-aware timestamp.")
        rendered = value.astimezone(UTC).isoformat()
    elif isinstance(value, str) and is_timestamp:
        try:
            parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            raise ValueError(f"{field_name} must be a timezone-aware timestamp.") from None
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError(f"{field_name} must be a timezone-aware timestamp.")
        rendered = parsed.astimezone(UTC).isoformat()
    elif isinstance(value, date):
        if is_timestamp:
            raise ValueError(f"{field_name} must be a timezone-aware timestamp.")
        rendered = value.isoformat()
    elif isinstance(value, str):
        rendered = value
    elif isinstance(value, (list, tuple)) and len(value) <= 100:
        rendered = ", ".join(_safe_value(item, field_name=field_name) for item in value)
    else:
        raise ValueError(f"{field_name} must be plain text, an integer, or a date.")
    rendered = " ".join(rendered.split())
    if not rendered or len(rendered) > 2_000:
        raise ValueError(f"{field_name} must contain 1 to 2000 characters.")
    if field_name == "event_timezone":
        try:
            ZoneInfo(rendered)
        except ZoneInfoNotFoundError:
            raise ValueError("event_timezone must be a valid IANA timezone.") from None
    return rendered


def _subject_values(
    key: str,
    *,
    event_reference: str,
    action_url: str,
    recipient_name: str,
    recipient_email: str,
    supplied: Mapping[str, object] | None,
) -> dict[str, str]:
    spec = EMAIL_CONTENT_SPECS[key]
    caller_values = dict(supplied or {})
    subject_variables = set(_SUBJECT_VARIABLE.findall(spec.subject))
    protected = {
        "company_name",
        "current_year",
        "dashboard_url",
        "event_id",
        "help_center_url",
        "recipient_email",
        "recipient_name",
        "support_url",
    }
    if "recipient_name" in subject_variables:
        protected.discard("recipient_name")
    if protected.intersection(caller_values):
        raise ValueError("Protected email variables cannot be supplied by an event.")
    allowed = {
        "event_timestamp",
        "event_timezone",
        "organization_id",
        "organization_name",
        "reference_id",
        *subject_variables,
    }
    unexpected = set(caller_values) - allowed
    if unexpected:
        raise ValueError("Unsupported email template variables were supplied.")
    values = {
        "company_name": "PesaGuard",
        "current_year": str(datetime.now(UTC).year),
        "dashboard_url": action_url,
        "event_id": event_reference,
        "help_center_url": public_url("/assistance/faq"),
        "recipient_email": recipient_email,
        "recipient_name": recipient_name,
        "support_url": public_url("/support"),
        "website_url": public_url("/"),
        "_identity_recipient_name": recipient_name,
    }
    values.update({name: _safe_value(value, field_name=name) for name, value in caller_values.items()})
    return values


def _render_subject(subject: str, values: Mapping[str, str]) -> str:
    def replace(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in values:
            raise ValueError(f"Missing required email subject variable: {name}.")
        return values[name]

    rendered = _SUBJECT_VARIABLE.sub(replace, subject)
    rendered = re.sub(r"[\r\n]+", " ", rendered).strip()
    if not rendered or len(rendered) > 200:
        raise ValueError("Rendered email subject must contain 1 to 200 characters.")
    return rendered


def _detail_value(
    field_key: str,
    details: Mapping[str, object],
    values: Mapping[str, str],
    *,
    template_key: str,
) -> str | None:
    if template_key in {
        "new_assisted_onboarding_request",
        "support_request_assigned",
    } and field_key == "requester_name":
        if field_key in details:
            return _safe_value(details[field_key], field_name=field_key)
        return None
    global_key = _DETAIL_GLOBAL_ALIASES.get(field_key, field_key)
    if global_key in _PROTECTED_DETAIL_GLOBALS:
        if global_key == "recipient_name":
            return values.get("_identity_recipient_name")
        return values.get(global_key)
    if field_key in details:
        return _safe_value(details[field_key], field_name=field_key)
    if global_key == "recipient_name":
        return values.get("_identity_recipient_name")
    return values.get(global_key)


def render_catalog_email(
    key: str,
    *,
    event_reference: str | None = None,
    action_url: str | None = None,
    details: Mapping[str, object] | None = None,
    template_variables: Mapping[str, object] | None = None,
    recipient_name: str | None = None,
    recipient_email: str | None = None,
    test_mode: bool = False,
    preview_only: bool = False,
    footer_links: Sequence[tuple[str, str]] = (),
    onboarding_submission_confirmation: bool = False,
    admin_account: bool = False,
) -> RenderedCatalogEmail:
    try:
        template = EMAIL_CATALOG[key]
    except (KeyError, TypeError):
        raise ValueError("Unknown PesaGuard email catalog template.") from None
    if template.secure_existing_flow and not preview_only:
        raise ValueError("This email requires its existing secret-safe authentication or invitation flow.")
    if preview_only and not test_mode:
        raise ValueError("Email preview rendering must use test mode.")
    if not isinstance(details, Mapping):
        if details is not None:
            raise ValueError("Email details must be a mapping.")
        details = {}
    if onboarding_submission_confirmation and key != "organization_application_submitted":
        raise ValueError("Onboarding submission copy is only valid for application submissions.")
    if admin_account and (key not in ADMIN_ACCOUNT_EMAIL_COPY or preview_only):
        raise ValueError("This catalog event does not support Admin account rendering.")
    variant = ADMIN_ACCOUNT_EMAIL_COPY.get(key) if admin_account else None
    if variant:
        expected_admin = admin_forgot_password_url() if variant.recovery else admin_account_entry_url()
        if action_url is not None and action_url != expected_admin:
            raise ValueError("Admin account emails require the correct Admin destination.")
        details = dict(details)
        for field in ("password_reset_link", "account_recovery_link", "sign_in_link"):
            if field in details:
                details[field] = expected_admin
        for field in (
            "instructions_if_the_sign_in_is_unfamiliar",
            "recommended_account_protection_steps",
            "available_next_steps",
            "instructions_if_the_change_was_unauthorized",
            "instructions_for_re_enabling_mfa",
        ):
            if field in details:
                details[field] = variant.next_step
    spec = EMAIL_CONTENT_SPECS[key]
    allowed_detail_keys = {field_key for field_key, _label in (*spec.required_fields, *spec.optional_fields)}
    if set(details) - allowed_detail_keys:
        unsupported = sorted(set(details) - allowed_detail_keys)
        raise ValueError(
            "Unsupported email detail fields were supplied: "
            + ", ".join(unsupported)
        )
    if footer_links:
        if key not in _PUBLIC_STATUS_CATALOG_ACTIONS:
            raise ValueError("Footer links are only supported for public status emails.")
        expected_labels = {"Manage notification preferences", "Unsubscribe"}
        if {label for label, _url in footer_links} != expected_labels or len(footer_links) != 2:
            raise ValueError("Public status emails require manage and unsubscribe footer links.")
        for _label, footer_url in footer_links:
            try:
                parsed_footer_url = urlsplit(footer_url)
            except (TypeError, ValueError):
                raise ValueError("Public status footer links must use the trusted status origin.") from None
            if (
                not is_url_for("status", footer_url)
                or parsed_footer_url.username is not None
                or parsed_footer_url.password is not None
                or parsed_footer_url.path not in ("", "/")
                or parsed_footer_url.query
            ):
                raise ValueError("Public status footer links must use the trusted status origin.")
    if not isinstance(recipient_name, str) or not recipient_name.strip():
        raise ValueError("A recipient name is required for a personalized email.")
    if not isinstance(recipient_email, str) or not recipient_email.strip():
        raise ValueError("A verified recipient email is required.")
    if not isinstance(event_reference, str) or not _EVENT_REFERENCE.fullmatch(event_reference):
        raise ValueError("event_reference must be a short opaque reference.")

    trusted_action_url = expected_admin if variant else _action_url(
        template,
        action_url,
        preview_only=preview_only,
    )
    name = _safe_value(recipient_name, field_name="recipient_name")
    email = _safe_value(recipient_email.strip().lower(), field_name="recipient_email")
    values = _subject_values(
        key,
        event_reference=event_reference,
        action_url=trusted_action_url,
        recipient_name=name,
        recipient_email=email,
        supplied=template_variables,
    )
    subject = _render_subject(spec.subject, values)
    admin_password_changed = key == "password_changed" and is_url_for(
        "admin", trusted_action_url, allow_query=False, allow_fragment=False,
    ) and urlsplit(trusted_action_url).path == "/forgot-password"
    if variant or admin_password_changed:
        subject = (variant or ADMIN_ACCOUNT_EMAIL_COPY["password_changed"]).subject
    is_access_request = (
        key == "organization_application_submitted"
        and not onboarding_submission_confirmation
        and str(details.get("request_type", "")).strip().casefold() == "access application"
    )
    if is_access_request:
        subject = "We received your PesaGuard access request"
    if test_mode:
        subject = f"[TEST] {subject}"
    cta_label = (
        "Track application"
        if is_access_request
        else variant.cta if variant
        else "Open Admin recovery" if admin_password_changed
        else spec.cta
    )
    rendered_fields: list[tuple[str, str]] = []
    missing_fields: list[str] = []
    required_fields = (
        (
            ("organization_name", "Organization"),
            ("application_id", "Reference"),
            ("submission_date", "Submission Date"),
            ("current_application_status", "Status"),
        )
        if onboarding_submission_confirmation
        else spec.required_fields
    )
    optional_fields = (
        ()
        if onboarding_submission_confirmation
        else spec.optional_fields
    )
    for field_key, label in required_fields:
        value = _detail_value(field_key, details, values, template_key=key)
        if value is None:
            missing_fields.append(field_key)
        else:
            rendered_fields.append((label, value))
    for field_key, label in optional_fields:
        value = _detail_value(field_key, details, values, template_key=key)
        if value is not None:
            rendered_fields.append((label, value))
    event_time = values.get("event_timestamp")
    has_specific_timestamp = any("timestamp" in label.lower() for label, _value in rendered_fields)
    if event_time and not has_specific_timestamp:
        rendered_fields.append(
            (
                "Event time",
                f"{event_time} ({values.get('event_timezone', 'UTC')})",
            )
        )
    if missing_fields:
        raise ValueError("Missing required email details: " + ", ".join(missing_fields))

    rendered_text = render_email_catalog_text(
            template_key=key,
            subject=subject,
            recipient_name=values.get("_identity_recipient_name", "there"),
            fields=rendered_fields,
            cta_label=cta_label,
            action_url=trusted_action_url,
            event_reference=event_reference,
            test_mode=test_mode,
            footer_links=footer_links,
            onboarding_submission_confirmation=onboarding_submission_confirmation,
            admin_account=admin_account,
        )

    return RenderedCatalogEmail(
        subject=subject,
        text=rendered_text,
        html=render_email_catalog_document(
                preheader=(
                    "Track your request while we review it."
                    if is_access_request else variant.lead if variant else f"{template.title}. {template.audience}."
                ),
                template_key=key,
                title="Access request received" if is_access_request else variant.title if variant else template.title,
                subject_label=f"{spec.number:02d} · {subject}",
                category_label=template.category.replace("_", " ").title(),
                recipient_name=name,
                fields=rendered_fields,
                cta_label=cta_label,
                action_url=trusted_action_url,
                event_reference=event_reference,
                test_mode=test_mode,
                footer_links=footer_links,
                onboarding_submission_confirmation=onboarding_submission_confirmation,
                admin_account=admin_account,
        ),
        sender_event=template.sender_event,
    )


def _queue_catalog_email(
    session: Session,
    *,
    key: str,
    tenant_id: str,
    event_id: str,
    recipient: str,
    recipient_name: str,
    action_url: str | None,
    details: Mapping[str, object] | None,
    template_variables: Mapping[str, object] | None,
    event_timestamp: str | datetime | None,
    test_mode: bool,
    idempotency_key: str | None = None,
    onboarding_submission_confirmation: bool = False,
    footer_links: Sequence[tuple[str, str]] = (),
    provider_headers: Mapping[str, str] | None = None,
    explicit_opt_in: bool = False,
    admin_account: bool = False,
) -> CommunicationNotification | None:
    try:
        template = EMAIL_CATALOG[key]
    except (KeyError, TypeError):
        raise ValueError("Unknown PesaGuard email catalog template.") from None
    if template.secure_existing_flow:
        raise ValueError("Use the existing secret-safe authentication or invitation email flow.")
    tenant_id = tenant_id.strip()
    event_id = event_id.strip()
    recipient = recipient.strip().lower()
    if not tenant_id or not event_id or not recipient:
        raise ValueError("tenant_id, event_id, and a verified recipient are required.")
    if template.feature_gate == "billing":
        raise ValueError("Billing email delivery is unavailable until billing is implemented.")
    if explicit_opt_in and (
        tenant_id != "public-status" or key not in _PUBLIC_STATUS_CATALOG_ACTIONS
    ):
        raise ValueError("Explicit opt-in is only valid for verified public status subscriptions.")
    if provider_headers is not None and (
        tenant_id != "public-status"
        or key not in _PUBLIC_STATUS_CATALOG_ACTIONS
        or set(provider_headers) != {"List-Unsubscribe", "List-Unsubscribe-Post"}
        or any(not isinstance(value, str) or "\r" in value or "\n" in value for value in provider_headers.values())
    ):
        raise ValueError("Only validated public status unsubscribe headers are supported.")

    preference = (
        session.query(CommunicationPreference).filter_by(tenant_id=tenant_id, recipient=recipient).one_or_none()
    )
    channels = (
        {str(channel).strip().lower() for channel in preference.channels}
        if preference is not None and isinstance(preference.channels, list)
        else set()
    )
    if explicit_opt_in and preference is not None and "email" not in channels:
        return None
    if not explicit_opt_in and template.requires_opt_in and "email" not in channels:
        return None
    if (
        not explicit_opt_in
        and preference is not None
        and channels
        and "email" not in channels
        and template.category not in {"account", "onboarding", "risk", "operations"}
    ):
        return None

    if not isinstance(template_variables, Mapping):
        if template_variables is not None:
            raise ValueError("Email template variables must be a mapping.")
        template_variables = {}
    variables = dict(template_variables)
    if event_timestamp is not None:
        variables.setdefault("event_timestamp", event_timestamp)
    variables.setdefault("event_timezone", "UTC")
    rendered = render_catalog_email(
        key,
        event_reference=event_id,
        action_url=action_url,
        details=details,
        template_variables=variables,
        recipient_name=recipient_name,
        recipient_email=recipient,
        test_mode=test_mode,
        footer_links=footer_links,
        onboarding_submission_confirmation=onboarding_submission_confirmation,
        admin_account=admin_account,
    )
    digest = hashlib.sha256(f"{tenant_id}:{key}:{event_id}:{recipient}".encode("utf-8")).hexdigest()
    priority = (
        CommunicationPriority.HIGH
        if template.category in {"account", "onboarding", "integration", "risk", "operations"}
        else CommunicationPriority.NORMAL
    )
    request = NotificationRequest(
        tenant_id=tenant_id,
        recipient=recipient,
        message=rendered.text,
        channel=CommunicationChannel.EMAIL,
        priority=priority,
        template_id=f"email.catalog.{key}",
        idempotency_key=idempotency_key or f"email-catalog:{digest}",
        variables={
            "purpose": rendered.sender_event,
            "subject": rendered.subject,
            "text": rendered.text,
            "html": rendered.html,
            "catalog_key": key,
            "event_reference": event_id,
            "template_version": SPEC_VERSION,
            **({"headers": dict(provider_headers)} if provider_headers else {}),
        },
        correlation_id=event_id[:128],
    )
    from .application.notification_service import NotificationService
    from .providers.email import CentralizedTransactionalEmailProvider

    return NotificationService(
        session,
        CentralizedTransactionalEmailProvider(),
    ).enqueue(request)


def queue_catalog_email_for_public_status_subscription(
    session: Session,
    *,
    subscription: object,
    event_type: str,
    event_id: str,
    action_url: str,
    details: Mapping[str, object],
    event_timestamp: str | datetime,
    manage_url: str,
    unsubscribe_url: str,
    one_click_unsubscribe_url: str,
) -> CommunicationNotification | None:
    """Queue catalog status mail only for a confirmed, category-opted-in subscriber."""
    catalog_event = _PUBLIC_STATUS_CATALOG_EVENTS.get(event_type)
    if catalog_event is None:
        raise ValueError("Unsupported public status catalog event.")
    if getattr(subscription, "confirmed", False) is not True:
        raise ValueError("Public status email recipient must have confirmed the subscription.")
    preferences = getattr(subscription, "notification_preferences", None)
    if not isinstance(preferences, Mapping) or preferences.get(catalog_event[1]) is not True:
        raise ValueError("Public status subscriber has not opted in to this event category.")
    recipient = getattr(subscription, "email", None)
    subscription_id = getattr(subscription, "id", None)
    if not isinstance(recipient, str) or not recipient.strip() or not isinstance(subscription_id, str):
        raise ValueError("Public status subscription identity is incomplete.")
    try:
        manage_parts = urlsplit(manage_url)
        unsubscribe_parts = urlsplit(unsubscribe_url)
        one_click_parts = urlsplit(one_click_unsubscribe_url)
    except ValueError:
        raise ValueError("Public status unsubscribe links are invalid.") from None
    token = unsubscribe_parts.fragment.removeprefix("unsubscribe=")
    valid_token = (
        re.fullmatch(r"[a-f0-9]{32}\.[a-f0-9]{64}", token) is not None
        and is_url_for("status", manage_url, allow_query=False)
        and manage_parts.username is None
        and manage_parts.password is None
        and manage_parts.path in ("", "/")
        and not manage_parts.query
        and manage_parts.fragment == f"manage={token}"
        and is_url_for("status", unsubscribe_url, allow_query=False)
        and unsubscribe_parts.username is None
        and unsubscribe_parts.password is None
        and unsubscribe_parts.path in ("", "/")
        and not unsubscribe_parts.query
        and is_url_for("api", one_click_unsubscribe_url, allow_fragment=False)
        and one_click_parts.username is None
        and one_click_parts.password is None
        and one_click_parts.path == "/public/status/subscriptions/unsubscribe"
        and not one_click_parts.fragment
        and parse_qs(one_click_parts.query).get("token") == [token]
    )
    if not valid_token:
        raise ValueError("Public status unsubscribe links are invalid.")
    template_variables = {}
    if catalog_event[0] == "scheduled_maintenance_announcement":
        maintenance_date = details.get("maintenance_date")
        if not isinstance(maintenance_date, str) or not maintenance_date.strip():
            raise ValueError("Scheduled maintenance email requires its scheduled date.")
        template_variables["maintenance_date"] = maintenance_date[:10]
    else:
        incident_id = details.get("incident_id")
        if not isinstance(incident_id, str) or not incident_id.strip():
            raise ValueError("Service incident email requires its incident reference.")
        template_variables["incident_id"] = incident_id
    notification = _queue_catalog_email(
        session,
        key=catalog_event[0],
        tenant_id="public-status",
        event_id=event_id,
        recipient=recipient,
        recipient_name="PesaGuard status subscriber",
        action_url=action_url,
        details=details,
        template_variables=template_variables,
        event_timestamp=event_timestamp,
        test_mode=False,
        idempotency_key=f"public-status:{subscription_id}:{event_id}",
        footer_links=(
            ("Manage notification preferences", manage_url),
            ("Unsubscribe", unsubscribe_url),
        ),
        provider_headers={
            "List-Unsubscribe": f"<{one_click_unsubscribe_url}>",
            "List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
        },
        explicit_opt_in=True,
    )
    return notification


def queue_catalog_email(
    session: Session,
    *,
    key: str,
    tenant_id: str,
    recipient_user_id: str,
    event_id: str,
    action_url: str | None = None,
    details: Mapping[str, object] | None = None,
    template_variables: Mapping[str, object] | None = None,
    event_timestamp: str | datetime | None = None,
    test_mode: bool = False,
    idempotency_key: str | None = None,
) -> CommunicationNotification | None:
    """Queue a verified tenant user's catalog email in the durable outbox."""
    from pesaguard_backend_pipeline.models import UserIdentity

    tenant = tenant_id.strip()
    user_id = recipient_user_id.strip()
    if not tenant or not user_id or not event_id.strip():
        raise ValueError("tenant_id, recipient_user_id, and event_id are required.")
    identity = session.query(UserIdentity).filter_by(tenant_id=tenant, user_id=user_id).one_or_none()
    if (
        identity is None
        or identity.email_verified is not True
        or not isinstance(identity.email, str)
        or identity.status in {"DELETED", "DEACTIVATED"}
    ):
        raise ValueError("Email recipient is not a verified user in this tenant.")
    recipient_name = identity.display_name or " ".join(
        part for part in (identity.first_name, identity.last_name) if part
    )
    return _queue_catalog_email(
        session,
        key=key,
        tenant_id=tenant,
        event_id=event_id,
        recipient=identity.email,
        recipient_name=recipient_name,
        action_url=action_url,
        details=details,
        template_variables=template_variables,
        event_timestamp=event_timestamp,
        test_mode=test_mode,
        idempotency_key=idempotency_key,
    )


def queue_catalog_email_for_account(
    session: Session,
    *,
    key: str,
    tenant_id: str,
    account: UserAccount,
    event_id: str,
    recipient_name: str | None = None,
    onboarding_submission_confirmation: bool = False,
    action_url: str | None = None,
    details: Mapping[str, object] | None = None,
    template_variables: Mapping[str, object] | None = None,
    event_timestamp: str | datetime | None = None,
    idempotency_key: str | None = None,
    allow_suspended: bool = False,
    organization_id: str | None = None,
) -> CommunicationNotification | None:
    """Queue a verified account email; suspended accounts require an explicit recovery notice."""
    if allow_suspended and key != "password_changed":
        raise ValueError("Suspended accounts may receive only password-recovery notices.")
    attributes = account.attributes if isinstance(account.attributes, dict) else {}
    allowed_statuses = {"active", "suspended"} if allow_suspended else {"active"}
    if (
        account.tenant_id != tenant_id.strip()
        or attributes.get("email_verified") is not True
        or not isinstance(account.email, str)
        or account.status not in allowed_statuses
    ):
        raise ValueError("Email recipient is not a verified user in this tenant.")
    admin_account = key in ADMIN_ACCOUNT_EMAIL_COPY and AuthRBAC.has_role(account, "super-admin")
    queue_security_in_app_notification(
        session,
        key=key,
        tenant_id=tenant_id,
        user_id=account.id,
        organization_id=organization_id or attributes.get("organization_id"),
        event_id=event_id,
        admin_account=admin_account,
    )
    return _queue_catalog_email(
        session,
        key=key,
        tenant_id=tenant_id,
        event_id=event_id,
        recipient=account.email,
        recipient_name=(recipient_name.strip() if isinstance(recipient_name, str) else "")
        or account.username,
        action_url=None if admin_account else action_url,
        details=details,
        template_variables=template_variables,
        event_timestamp=event_timestamp,
        test_mode=False,
        idempotency_key=idempotency_key,
        onboarding_submission_confirmation=onboarding_submission_confirmation,
        admin_account=admin_account,
    )


def queue_security_in_app_notification(
    session: Session,
    *,
    key: str,
    tenant_id: str,
    user_id: str,
    organization_id: object,
    event_id: str,
    admin_account: bool = False,
) -> None:
    """Persist one in-app security notice with the same event as its email."""
    copy = _SECURITY_IN_APP_COPY.get(key)
    if copy is None:
        return
    tenant = tenant_id.strip()
    user = user_id.strip()
    event = event_id.strip()
    if not tenant or not user or not event:
        raise ValueError("A tenant, user, and persisted event identity are required.")

    from pesaguard_backend_pipeline.models import OnboardingInAppNotification

    identity = hashlib.sha256(f"{tenant}:{key}:{event}".encode("utf-8")).hexdigest()
    idempotency_key = f"security-event:{identity}"
    if session.query(OnboardingInAppNotification.id).filter_by(
        tenant_id=tenant,
        idempotency_key=idempotency_key,
    ).first() is not None:
        return
    variant = ADMIN_ACCOUNT_EMAIL_COPY.get(key) if admin_account else None
    action_url = (
        admin_forgot_password_url() if variant.recovery else admin_account_entry_url()
    ) if variant else app_url(EMAIL_CATALOG[key].action_path)
    organization = (
        organization_id.strip()
        if isinstance(organization_id, str) and organization_id.strip()
        else None
    )
    try:
        with session.begin_nested():
            session.add(OnboardingInAppNotification(
                id=f"security_notification_{identity[:32]}",
                tenant_id=tenant,
                user_id=user,
                organization_id=organization,
                notification_type="risk_alert" if key == "high_priority_risk_alert" else "account_security",
                title=copy[0],
                message=copy[1],
                href=action_url,
                idempotency_key=idempotency_key,
                created_at=datetime.now(UTC),
            ))
            session.flush()
    except IntegrityError:
        if session.query(OnboardingInAppNotification.id).filter_by(
            tenant_id=tenant,
            idempotency_key=idempotency_key,
        ).first() is None:
            raise


def queue_invitation_expired_email(
    session: Session,
    *,
    tenant_id: str,
    recipient: str,
    recipient_name: str,
    organization_id: str,
    organization_name: str,
    inviter_name: str,
    invitation_id: str,
    expires_at: datetime,
) -> CommunicationNotification | None:
    """Queue the expiry notice to the address bound to the persisted invitation."""
    tenant = tenant_id.strip()
    address = recipient.strip().lower()
    if not tenant or not address or not invitation_id.strip():
        raise ValueError("A persisted invitation and intended recipient are required.")
    expiry = expires_at.astimezone(UTC) if expires_at.tzinfo else expires_at.replace(tzinfo=UTC)
    event_digest = hashlib.sha256(
        f"{tenant}:{invitation_id}:{expiry.isoformat()}".encode("utf-8")
    ).hexdigest()
    notification = _queue_catalog_email(
        session,
        key="invitation_expired",
        tenant_id=tenant,
        event_id=f"invitation_{event_digest[:32]}",
        recipient=address,
        recipient_name=recipient_name.strip() or "Invited user",
        action_url=None,
        details={
            "invitee_s_name": recipient_name.strip() or "Invited user",
            "organization_name": organization_name,
            "original_inviter": inviter_name.strip() or "Workspace administrator",
            "invitation_reference": invitation_id,
            "expiration_timestamp": expiry,
            "explanation_that_the_link_is_no_longer_valid": (
                "This invitation link is no longer valid because its expiry time has passed."
            ),
            "instructions_for_requesting_a_new_invitation": (
                "Contact the workspace administrator to request a new invitation."
            ),
        },
        template_variables={"organization_name": organization_name},
        event_timestamp=expiry,
        test_mode=False,
        idempotency_key=f"email-catalog:invitation-expired:{event_digest}",
    )
    from pesaguard_backend_pipeline.models import UserAccount

    account = session.query(UserAccount).filter_by(
        tenant_id=tenant,
        email=address,
        status="active",
    ).one_or_none()
    attributes = account.attributes if account is not None and isinstance(account.attributes, dict) else {}
    if account is not None and attributes.get("email_verified") is True:
        queue_security_in_app_notification(
            session,
            key="invitation_expired",
            tenant_id=tenant,
            user_id=account.id,
            organization_id=organization_id,
            event_id=f"invitation_{event_digest[:32]}",
        )
    return notification


def queue_catalog_email_for_platform_admins(
    session: Session,
    *,
    key: str,
    event_id: str,
    action_url: str,
    details: Mapping[str, object],
    event_timestamp: str | datetime,
    idempotency_key_prefix: str,
    template_variables: Mapping[str, object] | None = None,
    in_app_title: str | None = None,
    in_app_message: str | None = None,
) -> int:
    """Queue an operations catalog event only to active, verified platform admins."""
    if key not in _ADMIN_CATALOG_ACTIONS:
        raise ValueError("This email catalog event is not configured for platform administrators.")
    if (
        not isinstance(idempotency_key_prefix, str)
        or not idempotency_key_prefix.strip()
        or len(idempotency_key_prefix) > 160
        or re.fullmatch(r"[A-Za-z0-9._:-]+", idempotency_key_prefix) is None
    ):
        raise ValueError("A stable operations email idempotency key is required.")
    if (in_app_title is None) != (in_app_message is None):
        raise ValueError("Both in-app notification fields must be provided together.")
    if in_app_title is not None and (
        not in_app_title.strip()
        or len(in_app_title.strip()) > 160
        or not in_app_message
        or not in_app_message.strip()
        or len(in_app_message.strip()) > 1000
    ):
        raise ValueError("The platform administrator in-app notification is invalid.")
    trusted_action_url = _action_url(EMAIL_CATALOG[key], action_url)
    from pesaguard_backend_pipeline.models import UserAccount

    accounts = (
        session.query(UserAccount)
        .filter_by(status="active")
        .order_by(UserAccount.tenant_id.asc(), UserAccount.id.asc())
        .all()
    )
    queued = 0
    for account in accounts:
        roles = AuthRBAC.normalize_roles(account.roles)
        attributes = account.attributes if isinstance(account.attributes, dict) else {}
        if (
            not AuthRBAC.has_role(account, "super-admin")
            or not AuthRBAC.has_permission_for_roles(roles, "manage:all_tenants")
            or attributes.get("email_verified") is not True
            or not isinstance(account.email, str)
            or not account.email.strip()
            or not isinstance(account.username, str)
            or not account.username.strip()
            or not isinstance(account.tenant_id, str)
            or not account.tenant_id.strip()
            or account.tenant_id != account.tenant_id.strip()
        ):
            continue
        recipient_digest = hashlib.sha256(
            f"{account.tenant_id.strip()}:{account.email.strip().lower()}".encode("utf-8")
        ).hexdigest()[:32]
        notification = queue_catalog_email_for_account(
            session,
            key=key,
            tenant_id=account.tenant_id,
            account=account,
            event_id=event_id,
            action_url=trusted_action_url,
            details=details,
            template_variables=template_variables,
            event_timestamp=event_timestamp,
            idempotency_key=f"{idempotency_key_prefix}:{recipient_digest}",
        )
        if in_app_title is not None and in_app_message is not None:
            from pesaguard_backend_pipeline.models import OnboardingInAppNotification

            notice_digest = hashlib.sha256(
                f"{key}:{event_id}:{account.tenant_id}:{account.id}".encode("utf-8")
            ).hexdigest()
            notice_key = f"platform-admin-event:{notice_digest}"
            if not session.query(OnboardingInAppNotification.id).filter_by(
                tenant_id=account.tenant_id,
                idempotency_key=notice_key,
            ).first():
                try:
                    with session.begin_nested():
                        session.add(OnboardingInAppNotification(
                            id=f"platform_admin_notice_{notice_digest[:32]}",
                            tenant_id=account.tenant_id,
                            user_id=account.id,
                            organization_id=None,
                            notification_type="access_request",
                            title=in_app_title.strip(),
                            message=in_app_message.strip(),
                            href=trusted_action_url,
                            idempotency_key=notice_key,
                            created_at=datetime.now(UTC),
                        ))
                        session.flush()
                except IntegrityError:
                    if not session.query(OnboardingInAppNotification.id).filter_by(
                        tenant_id=account.tenant_id,
                        idempotency_key=notice_key,
                    ).first():
                        raise
        if notification is not None:
            queued += 1
    return queued
