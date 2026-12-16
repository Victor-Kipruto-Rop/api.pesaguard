from __future__ import annotations

import hashlib
import hmac
import html
import json
import logging
import os
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable
from urllib.parse import quote, urlencode

from auth_rbac import require_auth
from communications.application.email_service import EmailService
from communications.core.enums import CommunicationChannel, CommunicationPriority
from communications.core.exceptions import CommunicationError
from communications.core.interfaces import CommunicationProvider, NotificationRequest
from communications.providers.factory import build_default_provider_for_channel
from email_branding import render_email_action
from flask import Blueprint, current_app, jsonify, request
from models import (
    AssistedOnboardingCase,
    AssistedOnboardingRequest,
    AssistedOnboardingRequestEvent,
    OnboardingSubmission,
    Organization,
    OrganizationInvitation,
)
from onboarding_workflow_routes import (
    _email,
    _event,
    _now,
    _principal,
    _registration_digest,
    _serialize_case,
    _session_factory,
    _slug,
    _tenant_id,
    _user_id,
)
from public_contact import (
    _release_hourly_reservations,
    _reserve_hourly_submission,
    configured_contact_recipient, public_tracking_email_origin,
)
from rate_limiter import RateLimiter, rate_limit
from security_helpers import get_client_ip
from sqlalchemy import func, or_
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from werkzeug.exceptions import RequestEntityTooLarge

from pesaguard_backend_pipeline.email_cta import EmailCTAConfigurationError, email_origin
from pesaguard_backend_pipeline.data_protection import decrypt_value, encrypt_value

logger = logging.getLogger("pesaguard.assisted_onboarding")
MAX_BODY_BYTES = 32_768
REQUEST_STATUSES = {
    "RECEIVED",
    "CONTACT_PENDING",
    "CONTACTED",
    "IN_PROGRESS",
    "ON_HOLD",
    "APPROVED",
    "REJECTED",
    "CONVERTED_TO_CASE",
    "CLOSED",
    "DUPLICATE",
    "SPAM",
}
REQUEST_TRANSITIONS = {
    "RECEIVED": {
        "CONTACT_PENDING", "CONTACTED", "IN_PROGRESS", "ON_HOLD",
        "CLOSED", "DUPLICATE", "SPAM",
    },
    "CONTACT_PENDING": {
        "CONTACTED", "IN_PROGRESS", "ON_HOLD", "CLOSED", "DUPLICATE", "SPAM",
    },
    "CONTACTED": {
        "CONTACT_PENDING", "IN_PROGRESS", "ON_HOLD", "CLOSED", "DUPLICATE", "SPAM",
    },
    "IN_PROGRESS": {
        "CONTACT_PENDING", "CONTACTED", "ON_HOLD", "APPROVED", "REJECTED", "CLOSED",
    },
    "ON_HOLD": {"CONTACT_PENDING", "CONTACTED", "IN_PROGRESS", "CLOSED"},
    "APPROVED": {"CONVERTED_TO_CASE", "CLOSED"},
    "REJECTED": set(),
    "CONVERTED_TO_CASE": set(),
    "CLOSED": set(),
    "DUPLICATE": set(),
    "SPAM": set(),
}
ASSISTANCE_OPTIONS = {
    "new_organization_registration",
    "organization_information",
    "document_collection",
    "mpesa_integration",
    "reconciliation_configuration",
    "general_onboarding",
}
CONTACT_METHODS = {"email", "phone", "whatsapp"}
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
PHONE_PATTERN = re.compile(r"^\+[1-9]\d{7,14}$")
IDEMPOTENCY_UUID_PATTERN = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", re.IGNORECASE)
CUSTOMER_UPDATE_BLOCKED_STATUSES = {"CLOSED", "DUPLICATE", "SPAM"}


def _error(code: str, message: str, status: int, fields: dict[str, str] | None = None):
    payload: dict[str, Any] = {"error": code, "message": message}
    if fields:
        payload["fields"] = fields
    return jsonify(payload), status


def _tracking_secret() -> bytes:
    value = os.getenv("PESAGUARD_CONTACT_IDEMPOTENCY_SECRET") or os.getenv("JWT_SECRET_KEY", "")
    secret = value.encode("utf-8")
    if len(secret) < 32:
        raise ValueError("A 32-byte assisted onboarding tracking secret is required.")
    return secret


def _tracking_token(secret: bytes, request_id: str, idempotency_key: str) -> str:
    return hmac.new(
        secret,
        f"assisted-onboarding-track:{request_id}:{idempotency_key}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _clean(value: Any, *, limit: int, required: bool = False) -> str | None:
    if not isinstance(value, str):
        return None if required else ""
    cleaned = " ".join(value.strip().split())
    if required and not cleaned:
        return None
    if len(cleaned) > limit:
        return None
    return cleaned


def _validate_payload(payload: dict[str, Any]) -> tuple[dict[str, Any] | None, dict[str, str]]:
    errors: dict[str, str] = {}
    request_type = payload.get("request_type", "assisted_onboarding")
    if not isinstance(request_type, str) or request_type not in {
        "assisted_onboarding",
        "access_application",
    }:
        errors["request_type"] = "Choose a valid request type."
        request_type = "assisted_onboarding"
    full_name = _clean(payload.get("full_name"), limit=120, required=True)
    work_email = _email(payload.get("work_email"))
    phone = _clean(payload.get("phone"), limit=16, required=True)
    preferred_contact_method = _clean(
        payload.get("preferred_contact_method"),
        limit=16,
        required=True,
    )
    job_title = _clean(payload.get("job_title"), limit=120, required=True)
    department = _clean(payload.get("department"), limit=120)
    organization_name = _clean(payload.get("organization_name"), limit=200, required=True)
    trading_name = _clean(payload.get("trading_name"), limit=200)
    organization_type = _clean(payload.get("organization_type"), limit=80, required=True)
    country = _clean(payload.get("country"), limit=80, required=True)
    county = _clean(payload.get("county"), limit=80, required=True)
    operating_address = _clean(payload.get("operating_address"), limit=500)
    registration_number = _clean(payload.get("registration_number"), limit=80)
    website = _clean(payload.get("website"), limit=2048)
    organization_size = _clean(payload.get("organization_size"), limit=120)
    transaction_volume = _clean(payload.get("estimated_transaction_volume"), limit=120)
    description = _clean(payload.get("description"), limit=4000, required=True)
    preferred_contact_time = _clean(payload.get("preferred_contact_time"), limit=160)
    preferred_meeting_date = _clean(payload.get("preferred_meeting_date"), limit=10)
    preferred_meeting_time = _clean(payload.get("preferred_meeting_time"), limit=8)
    additional_notes = _clean(payload.get("additional_notes"), limit=2000)
    assistance = payload.get("assistance")
    has_used_reconciliation_system = payload.get("has_used_reconciliation_system")
    if not isinstance(has_used_reconciliation_system, bool):
        errors["has_used_reconciliation_system"] = "Choose whether your organization has used a reconciliation system."
        has_used_reconciliation_system = False
    reconciliation_system_details = _clean(
        payload.get("reconciliation_system_details"),
        limit=2000,
        required=has_used_reconciliation_system,
    )

    if not full_name or len(full_name) < 2:
        errors["full_name"] = "Enter your full name."
    if not work_email:
        errors["work_email"] = "Enter a valid work email."
    if not phone or not PHONE_PATTERN.fullmatch(phone):
        errors["phone"] = "Enter a phone number in international format, such as +254712345678."
    if not preferred_contact_method or preferred_contact_method not in CONTACT_METHODS:
        errors["preferred_contact_method"] = "Choose a valid preferred contact method."
    if not job_title:
        errors["job_title"] = "Enter your job title or position."
    if department is None:
        errors["department"] = "Enter a department or team of 120 characters or fewer."
    if not organization_name:
        errors["organization_name"] = "Enter your organization name."
    if not registration_number and (
        request_type != "access_application" or organization_type != "Other"
    ):
        errors["registration_number"] = "Enter your registration number."
    if not organization_type:
        errors["organization_type"] = "Choose your organization type."
    if not country:
        errors["country"] = "Enter your country."
    if not county:
        errors["county"] = "Enter your county or region."
    if has_used_reconciliation_system and not reconciliation_system_details:
        errors["reconciliation_system_details"] = "Tell us which reconciliation system you used."
    if not description or len(description) < 10:
        errors["description"] = "Describe the help you need in at least 10 characters."
    if website and not re.fullmatch(r"https?://[^\s]+", website, re.IGNORECASE):
        errors["website"] = "Enter a website address beginning with https://."
    if preferred_meeting_date:
        try:
            datetime.strptime(preferred_meeting_date, "%Y-%m-%d")
        except ValueError:
            errors["preferred_meeting_date"] = "Choose a valid preferred meeting date."
    if preferred_meeting_time and not re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d", preferred_meeting_time):
        errors["preferred_meeting_time"] = "Choose a valid preferred meeting time."
    if not isinstance(assistance, list) or not assistance:
        errors["assistance"] = "Choose at least one type of assistance."
    elif any(not isinstance(item, str) or item not in ASSISTANCE_OPTIONS for item in assistance):
        errors["assistance"] = "Choose valid assistance options."
    if payload.get("consent") is not True:
        errors["consent"] = "Confirm the privacy notice and contact consent to continue."
    if request_type == "access_application":
        if payload.get("terms_acknowledgement") is not True:
            errors["terms_acknowledgement"] = "Confirm that you agree to the Terms of Service."
        if payload.get("authorized_submission") is not True:
            errors["authorized_submission"] = "Confirm that you are authorized to submit this request."
    if errors:
        return None, errors

    return {
        "request_type": request_type,
        "full_name": full_name,
        "work_email": work_email,
        "phone": phone,
        "preferred_contact_method": preferred_contact_method,
        "job_title": job_title,
        "department": department or "",
        "organization_name": organization_name,
        "trading_name": trading_name,
        "organization_type": organization_type,
        "registration_number": registration_number,
        "country": country,
        "county": county,
        "operating_address": operating_address,
        "website": website,
        "organization_size": organization_size,
        "estimated_transaction_volume": transaction_volume,
        "has_used_reconciliation_system": has_used_reconciliation_system,
        "reconciliation_system_details": (
            reconciliation_system_details if has_used_reconciliation_system else ""
        ),
        "assistance": list(dict.fromkeys(assistance)),
        "description": description,
        "preferred_contact_time": preferred_contact_time,
        "preferred_meeting_date": preferred_meeting_date,
        "preferred_meeting_time": preferred_meeting_time,
        "additional_notes": additional_notes,
        "terms_acknowledgement": payload.get("terms_acknowledgement") is True,
        "authorized_submission": payload.get("authorized_submission") is True,
    }, {}


def _record_request_event(
    session,
    *,
    request_id: str,
    event_type: str,
    idempotency_key: str,
    actor_user_id: str | None = None,
    from_status: str | None = None,
    to_status: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    if session.query(AssistedOnboardingRequestEvent.id).filter_by(
        request_id=request_id,
        idempotency_key=idempotency_key,
    ).first():
        return
    session.add(AssistedOnboardingRequestEvent(
        id=f"assisted_request_event_{uuid.uuid4().hex[:20]}",
        request_id=request_id,
        event_type=event_type,
        from_status=from_status,
        to_status=to_status,
        actor_user_id=actor_user_id,
        details=details or {},
        idempotency_key=idempotency_key,
        created_at=_now(),
    ))


def _status_next_action(status: str) -> str:
    return {
        "RECEIVED": "PesaGuard Operations will review your request.",
        "CONTACT_PENDING": "PesaGuard Operations will contact you about the next steps.",
        "CONTACTED": "Follow the instructions shared by PesaGuard Operations.",
        "IN_PROGRESS": "PesaGuard Operations is reviewing your request.",
        "ON_HOLD": "Your request is on hold. Review the update from PesaGuard Operations.",
        "APPROVED": "Your request is approved. PesaGuard Operations will guide the next onboarding steps.",
        "REJECTED": "PesaGuard Operations has completed its review. Read the update for next steps.",
        "CONVERTED_TO_CASE": "Your administrator will receive a separate secure invitation when the case is ready.",
        "CLOSED": "Contact PesaGuard support if you need help with this request.",
        "DUPLICATE": "This request was marked as a duplicate. Contact PesaGuard support if that is incorrect.",
        "SPAM": "Contact PesaGuard support if you believe this status is incorrect.",
    }.get(status, "PesaGuard Operations will contact you about the next steps.")


def _is_tracking_expired(record: AssistedOnboardingRequest) -> bool:
    expires_at = record.tracking_expires_at
    if expires_at.tzinfo is None or expires_at.utcoffset() is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    return expires_at <= _now()


def _enqueue_email(
    session,
    provider: CommunicationProvider,
    *,
    recipient: str,
    subject: str,
    text: str,
    markup: str,
    purpose: str,
    idempotency_key: str,
    reply_to: str,
):
    return EmailService(session, provider=provider).enqueue(
        NotificationRequest(
            tenant_id="pesaguard-assisted-onboarding",
            recipient=recipient,
            message=text,
            channel=CommunicationChannel.EMAIL,
            priority=CommunicationPriority.HIGH,
            idempotency_key=idempotency_key,
            variables={
                "subject": subject,
                "html": markup,
                "reply_to": reply_to,
                "purpose": purpose,
            },
        )
    )


def _request_summary_fields(values: dict[str, Any]) -> list[tuple[str, str]]:
    assistance_labels = {
        "new_organization_registration": "Registering a new organization",
        "organization_information": "Completing organization information",
        "document_collection": "Collecting verification documents",
        "mpesa_integration": "Configuring M-Pesa integration",
        "reconciliation_configuration": "Setting up reconciliation",
        "general_onboarding": "General onboarding guidance",
    }
    contact_method_labels = {
        "email": "Email",
        "phone": "Phone call",
        "whatsapp": "WhatsApp",
    }
    assistance = values.get("assistance", [])
    assistance_text = ", ".join(
        assistance_labels.get(item, item.replace("_", " ").capitalize())
        for item in assistance
    ) if isinstance(assistance, list) else ""
    has_used_reconciliation_system = values.get("has_used_reconciliation_system")
    summary = [
        ("Request type", "Access application" if values.get("request_type") == "access_application" else "Assisted onboarding"),
        ("Organization", values.get("organization_name")),
        ("Organization type", values.get("organization_type")),
        ("Trading name", values.get("trading_name")),
        ("Registration number", values.get("registration_number")),
        ("Country", values.get("country")),
        ("County or region", values.get("county")),
        ("Business operating address", values.get("operating_address")),
        ("Website", values.get("website")),
        ("Organization size", values.get("organization_size")),
        ("Approximate monthly transaction volume", values.get("estimated_transaction_volume")),
        ("Contact name", values.get("full_name")),
        ("Work email", values.get("work_email")),
        ("Phone", values.get("phone")),
        ("Position", values.get("job_title")),
        ("Department or team", values.get("department")),
        ("Preferred contact method", contact_method_labels.get(values.get("preferred_contact_method"))),
        ("Assistance requested", assistance_text),
        ("Request details", values.get("description")),
        (
            "Previously used a reconciliation system",
            "Yes" if has_used_reconciliation_system is True else "No" if has_used_reconciliation_system is False else "",
        ),
        (
            "Reconciliation system details",
            values.get("reconciliation_system_details")
            if has_used_reconciliation_system is True
            else "",
        ),
        ("Preferred contact time", values.get("preferred_contact_time")),
        ("Preferred meeting date", values.get("preferred_meeting_date")),
        ("Preferred meeting time", values.get("preferred_meeting_time")),
        ("Additional notes", values.get("additional_notes")),
    ]
    return [
        (label, value.strip())
        for label, value in summary
        if isinstance(value, str) and value.strip()
    ]


def _staff_request_url(request_id: str) -> str | None:
    """Send staff to the protected console, never to the applicant's tracker."""
    # Legacy deployments supplied the full route rather than the bare origin.
    configured = (
        "" if os.getenv("PESAGUARD_EMAIL_ADMIN_ORIGIN", "").strip()
        else os.getenv("ASSISTED_ONBOARDING_ADMIN_URL", "").strip()
    )
    if configured.endswith(("/assisted-onboarding", "/assisted-onboarding/")):
        configured = configured.removesuffix("/").removesuffix("/assisted-onboarding")
    try:
        origin = email_origin("admin", configured_value=configured or None)
    except EmailCTAConfigurationError:
        logger.error("Assisted onboarding staff link omitted: admin email origin is not trusted.")
        return None
    return f"{origin}/assisted-onboarding?" + urlencode({"request": request_id})


def _assisted_tracking_url(reference: str, tracking_token: str) -> str | None:
    try:
        origin = public_tracking_email_origin()
    except EmailCTAConfigurationError:
        # Do not include the tracking secret in a fallback or in the log.
        logger.error("Assisted onboarding tracking link omitted: public email origin is not trusted.")
        return None
    return (
        f"{origin}/assisted-onboarding/track?"
        + urlencode({"reference": reference})
        + "#token=" + quote(tracking_token, safe="")
    )


def _assisted_action(label: str, url: str | None, fallback: str) -> tuple[str, str]:
    if url is None:
        return fallback, f"<p>{html.escape(fallback)}</p>"
    return f"{label}: {url}", render_email_action(label, url)


_STAFF_LINK_FALLBACK = "Open the Operations workspace and find this request using its reference."
_TRACK_LINK_FALLBACK = "Keep the reference above and contact PesaGuard to request a secure tracking link."


def _organization_available_for_conversion(session, organization) -> bool:
    """Never attach a public request to another case, applicant or invitation."""
    if (
        organization is None or organization.status != "draft"
        or organization.owner_user_id is not None
        or organization.onboarding_method not in {"SELF_SERVICE", "ASSISTED"}
    ):
        return False
    scope = {"tenant_id": organization.tenant_id, "organization_id": organization.id}
    return (
        session.query(OnboardingSubmission.id).filter_by(**scope).first() is None
        and session.query(AssistedOnboardingCase.id).filter_by(**scope).first() is None
        and session.query(OrganizationInvitation.id).filter_by(**scope).filter(
            OrganizationInvitation.status.in_(("pending", "accepted")),
        ).first() is None
    )


def _public_assisted_handoff(session, record: AssistedOnboardingRequest) -> str | None:
    """Project only the next safe public action, not private case/application data."""
    if record.status != "CONVERTED_TO_CASE":
        return None
    case = session.query(AssistedOnboardingCase).filter_by(source_request_id=record.id).one_or_none()
    if case is None:
        return "WAITING_FOR_INVITATION"
    if str(case.status or "").lower() in {"cancelled", "closed", "withdrawn"}:
        return "CASE_CLOSED"
    if not case.invitation_id:
        return "WAITING_FOR_INVITATION"
    invitation = session.query(OrganizationInvitation).filter_by(
        id=case.invitation_id, assisted_case_id=case.id, tenant_id=case.tenant_id,
        organization_id=case.organization_id, invitation_type="onboarding_admin",
    ).one_or_none()
    if invitation is None:
        return "WAITING_FOR_INVITATION"
    if invitation.status == "accepted" and invitation.accepted_at is not None:
        return "CONTINUE_IN_APP"
    expires = invitation.expires_at
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    if invitation.status != "pending" or expires <= _now():
        return "WAITING_FOR_INVITATION"
    if invitation.provider_status in {"failed", "bounced", "complained", "rejected"}:
        return "DELIVERY_NEEDS_ATTENTION"
    if invitation.provider_status in {"accepted", "delivered", "sent", "submitted"}:
        return "INVITATION_ISSUED"
    return "WAITING_FOR_INVITATION"


def _queue_request_emails(
    session_factory: Callable[[], Any],
    provider: CommunicationProvider,
    record: AssistedOnboardingRequest,
    tracking_token: str,
    request_values: dict[str, Any],
) -> bool:
    track_text, track_html = _assisted_action(
        "Track My Request", _assisted_tracking_url(record.reference_number, tracking_token), _TRACK_LINK_FALLBACK,
    )
    admin_text, admin_html = _assisted_action(
        "Open the Operations workspace", _staff_request_url(record.id), _STAFF_LINK_FALLBACK,
    )
    recipient = (
        os.getenv("ASSISTED_ONBOARDING_NOTIFICATION_EMAIL", "").strip()
        or configured_contact_recipient("sales")
    )
    summary_fields = _request_summary_fields(request_values)
    summary_text = "\n".join(f"- {label}: {value}" for label, value in summary_fields)
    summary_markup = "".join(
        f"<li><strong>{html.escape(label)}:</strong> {html.escape(value)}</li>"
        for label, value in summary_fields
    )
    messages = [
        (
            recipient,
            f"New assisted onboarding request: {record.reference_number}",
            (
                f"New PesaGuard assisted onboarding request\n\nReference: {record.reference_number}\n"
                f"Organization: {record.organization_name}\nContact: {record.full_name}\n"
                f"Email: {record.work_email}\n\n{admin_text}"
            ),
            (
                "<h2>New assisted onboarding request</h2>"
                f"<p><strong>Reference:</strong> {html.escape(record.reference_number)}</p>"
                f"<p><strong>Organization:</strong> {html.escape(record.organization_name)}</p>"
                f"<p><strong>Contact:</strong> {html.escape(record.full_name)}</p>"
                f"<p><strong>Email:</strong> {html.escape(record.work_email)}</p>"
                + admin_html
            ),
            "assisted_onboarding_operations_request",
            f"assisted-request:{record.id}:operations",
            "support@pesaguard.co.ke",
        ),
        (
            record.work_email,
            f"We received your PesaGuard request {record.reference_number}",
            (
                f"Hello {record.full_name},\n\n"
                "Your request has been received. The PesaGuard team will review your request and contact you using your preferred contact method.\n\n"
                f"Reference: {record.reference_number}\n\n"
                f"Request summary:\n{summary_text}\n\n"
                f"{track_text}\n\n"
                "Approval is required before tenant dashboard access is available.\n\nPesaGuard"
            ),
            (
                f"<p>Hello {html.escape(record.full_name)},</p>"
                "<p>Your request has been received. The PesaGuard team will review your request and contact you using your preferred contact method.</p>"
                f"<p>Reference: <strong>{html.escape(record.reference_number)}</strong></p>"
                f"<h3>Request summary</h3><ul>{summary_markup}</ul>"
                + track_html
                + "<p>Approval is required before tenant dashboard access is available.</p><p>PesaGuard</p>"
            ),
            "assisted_onboarding_request_acknowledgement",
            f"assisted-request:{record.id}:requester",
            "support@pesaguard.co.ke",
        ),
    ]

    queued = True
    with session_factory() as session:
        try:
            for to, subject, text, markup, purpose, key, reply_to in messages:
                if not to:
                    queued = False
                    logger.error(
                        "Assisted onboarding notification recipient is not configured (request_id=%s purpose=%s).",
                        record.id,
                        purpose,
                    )
                    _record_request_event(
                        session,
                        request_id=record.id,
                        event_type="notification_enqueue_failed",
                        idempotency_key=f"{key}:recipient-missing",
                        details={"purpose": purpose, "reason": "recipient_not_configured"},
                    )
                    continue
                _enqueue_email(
                    session,
                    provider,
                    recipient=to,
                    subject=subject,
                    text=text,
                    markup=markup,
                    purpose=purpose,
                    idempotency_key=key,
                    reply_to=reply_to,
                )
            session.commit()
        except (SQLAlchemyError, ValueError) as error:
            queued = False
            session.rollback()
            logger.error(
                "Assisted onboarding notification could not be queued (request_id=%s error_type=%s).",
                record.id,
                type(error).__name__,
            )
            try:
                with session_factory() as failure_session:
                    _record_request_event(
                        failure_session,
                        request_id=record.id,
                        event_type="notification_enqueue_failed",
                        idempotency_key=f"assisted-request:{record.id}:notifications-failed",
                        details={"reason": "outbox_unavailable"},
                    )
                    failure_session.commit()
            except SQLAlchemyError as audit_error:
                logger.error(
                    "Assisted onboarding notification failure could not be audited (request_id=%s error_type=%s).",
                    record.id,
                    type(audit_error).__name__,
                )
    return queued


def _enqueue_customer_update_email(
    session,
    provider: CommunicationProvider,
    *,
    record: AssistedOnboardingRequest,
    update_id: str,
) -> bool:
    """Enqueue under the request lock, atomically with the receipt or repair marker."""
    recipient = (
        os.getenv("ASSISTED_ONBOARDING_NOTIFICATION_EMAIL", "").strip()
        or configured_contact_recipient("sales")
    )
    reason = "recipient_not_configured"
    if recipient:
        admin_text, admin_html = _assisted_action(
            "Open the Operations workspace", _staff_request_url(record.id), _STAFF_LINK_FALLBACK,
        )
        try:
            # A failed enqueue must not discard the customer's saved response.
            with session.begin_nested():
                _enqueue_email(
                    session,
                    provider,
                    recipient=recipient,
                    subject=f"Customer added information: {record.reference_number}",
                    text=(
                        f"New customer information was added to assisted onboarding request {record.reference_number} "
                        f"for {record.organization_name}.\n\n{admin_text}"
                    ),
                    markup=(
                        "<h2>Customer added information</h2>"
                        f"<p>New information was added to request <strong>{html.escape(record.reference_number)}</strong> "
                        f"for {html.escape(record.organization_name)}.</p>"
                        + admin_html
                    ),
                    purpose="assisted_onboarding_customer_update",
                    idempotency_key=f"assisted-request:{record.id}:customer-update:{update_id}",
                    reply_to="support@pesaguard.co.ke",
                )
            return True
        except (SQLAlchemyError, ValueError, CommunicationError) as error:
            reason = "outbox_unavailable"
            logger.error(
                "Assisted onboarding update notification could not be queued (request_id=%s error_type=%s).",
                record.id,
                type(error).__name__,
            )
    else:
        logger.error(
            "Assisted onboarding update recipient is not configured (request_id=%s).",
            record.id,
        )
    _record_request_event(
        session,
        request_id=record.id,
        event_type="notification_enqueue_failed",
        idempotency_key=f"customer-information-notification-failed:{update_id}",
        details={"purpose": "assisted_onboarding_customer_update", "reason": reason},
    )
    return False


def _enqueue_customer_status_email(
    session,
    provider: CommunicationProvider,
    item: AssistedOnboardingRequest,
    *,
    update_id: str,
) -> bool:
    if item.status == "SPAM":
        return False
    try:
        token = _tracking_token(_tracking_secret(), item.id, item.idempotency_key)
    except ValueError as error:
        logger.error(
            "Assisted onboarding status notification is unavailable (request_id=%s error_type=%s).",
            item.id,
            type(error).__name__,
        )
        return False
    track_text, track_html = _assisted_action(
        "Track your request securely", _assisted_tracking_url(item.reference_number, token), _TRACK_LINK_FALLBACK,
    )
    update = item.customer_visible_update or _status_next_action(item.status)
    status_label = item.status.replace("_", " ")
    _enqueue_email(
        session,
        provider,
        recipient=item.work_email,
        subject=f"Update on your PesaGuard request {item.reference_number}",
        text=(
            f"Hello {item.full_name},\n\n"
            "PesaGuard Operations updated your assisted onboarding request.\n"
            f"Reference: {item.reference_number}\nStatus: {status_label}\n\n{update}\n\n"
            f"{track_text}\n\nPesaGuard"
        ),
        markup=(
            f"<p>Hello {html.escape(item.full_name)},</p>"
            "<p>PesaGuard Operations updated your assisted onboarding request.</p>"
            f"<p><strong>Reference:</strong> {html.escape(item.reference_number)}</p>"
            f"<p><strong>Status:</strong> {html.escape(status_label)}</p>"
            f"<p>{html.escape(update)}</p>"
            + track_html
            + "<p>PesaGuard</p>"
        ),
        purpose="assisted_onboarding_request_status_update",
        idempotency_key=f"assisted-request:{item.id}:review:{update_id}",
        reply_to="support@pesaguard.co.ke",
    )
    return True


def _queue_tracking_link_email(
    session_factory: Callable[[], Any],
    provider: CommunicationProvider,
    item: AssistedOnboardingRequest,
    tracking_token: str,
) -> bool:
    track_url = _assisted_tracking_url(item.reference_number, tracking_token)
    if track_url is None:
        return False
    minute_key = _now().strftime("%Y%m%d%H%M")
    try:
        with session_factory() as session:
            _enqueue_email(
                session,
                provider,
                recipient=item.work_email,
                subject=f"Your secure PesaGuard tracking link {item.reference_number}",
                text=(
                    f"Hello {item.full_name},\n\n"
                    "A secure link was requested for your PesaGuard request. "
                    "Use the link below to view its current status.\n\n"
                    f"Reference: {item.reference_number}\n"
                    f"Track your request securely: {track_url}\n\n"
                    "If you did not request this link, you can ignore this message.\n\nPesaGuard"
                ),
                markup=(
                    f"<p>Hello {html.escape(item.full_name)},</p>"
                    "<p>A secure link was requested for your PesaGuard request. "
                    "Use the link below to view its current status.</p>"
                    f"<p>Reference: <strong>{html.escape(item.reference_number)}</strong></p>"
                    + render_email_action("Track your request securely", track_url)
                    + "<p>If you did not request this link, you can ignore this message.</p><p>PesaGuard</p>"
                ),
                purpose="assisted_onboarding_tracking_link",
                idempotency_key=f"assisted-request:{item.id}:tracking-link:{minute_key}",
                reply_to="support@pesaguard.co.ke",
            )
            session.commit()
        return True
    except (SQLAlchemyError, ValueError) as error:
        logger.error(
            "Assisted onboarding tracking link could not be queued (request_id=%s error_type=%s).",
            item.id,
            type(error).__name__,
        )
        return False


def create_assisted_onboarding_blueprint(
    session_factory: Callable[[], Any] | None = None,
    email_provider: CommunicationProvider | None = None,
    submission_limiter: RateLimiter | None = None,
) -> Blueprint:
    session_factory = session_factory or (lambda: _session_factory()())
    provider = email_provider or build_default_provider_for_channel(CommunicationChannel.EMAIL)
    hourly_limiter = submission_limiter or RateLimiter(default_max_per_minute=30, fail_closed=True)
    blueprint = Blueprint(
        "assisted_onboarding_intake",
        __name__,
        url_prefix="/auth/onboarding",
    )

    @blueprint.post("/public/assisted-requests")
    @rate_limit(max_requests_per_minute=30, endpoint_name="assisted_onboarding_request", fail_closed=True)
    def submit_assisted_request():
        if not request.is_json:
            return _error("unsupported_media_type", "Send the form as JSON.", 415)
        if len(request.get_data(cache=True)) > MAX_BODY_BYTES:
            return _error("request_too_large", "The form is too large.", 413)
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return _error("invalid_request", "Check the form and try again.", 400)
        if payload.get("website_honeypot"):
            return _error("invalid_submission", "Check the form and try again.", 400)
        values, validation_errors = _validate_payload(payload)
        if validation_errors:
            return _error("validation_failed", "Check the highlighted fields and try again.", 400, validation_errors)

        raw_key = request.headers.get("Idempotency-Key", "")
        try:
            idempotency_key = str(uuid.UUID(raw_key))
        except (ValueError, AttributeError):
            return _error("invalid_idempotency_key", "Refresh the page and try again.", 400)

        try:
            secret = _tracking_secret()
        except ValueError:
            current_app.logger.error("Assisted onboarding tracking secret is missing or too short.")
            return _error("submission_unavailable", "We couldn't send your request. Please try again.", 503)
        client_ip = get_client_ip(request)
        client_fingerprint = hmac.new(
            secret,
            f"{client_ip}\0{values['work_email']}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        fingerprint = hashlib.sha256(
            json.dumps(values, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        session = session_factory()
        reservations: list[tuple[str, str, str]] = []
        record = None
        token = ""
        notifications_queued = True
        try:
            record = session.query(AssistedOnboardingRequest).filter_by(
                idempotency_key=idempotency_key,
            ).one_or_none()
            if record and (
                record.payload_fingerprint != fingerprint
                or record.idempotency_client_fingerprint != client_fingerprint
            ):
                return _error("idempotency_key_conflict", "Refresh the page and try again.", 409)
            if record is None:
                try:
                    reservations, retry_after = _reserve_hourly_submission(
                        hourly_limiter,
                        client_ip=client_ip,
                        email=values["work_email"],
                        idempotency_key=idempotency_key,
                        enquiry_type="assisted_onboarding",
                    )
                except RuntimeError as error:
                    current_app.logger.error(
                        "Assisted onboarding rate limiter is unavailable (error_type=%s).",
                        type(error).__name__,
                    )
                    return _error(
                        "rate_limiter_unavailable",
                        "Submission protection is temporarily unavailable. Please try again.",
                        503,
                    )
                if reservations is None:
                    response = jsonify({
                        "error": "rate_limit_exceeded",
                        "message": "You have reached the request limit. Please try again later.",
                        "retry_after_seconds": retry_after,
                    })
                    response.headers["Retry-After"] = str(retry_after)
                    return response, 429
                now = _now()
                record_id = f"assisted_request_{uuid.uuid4().hex[:20]}"
                reference = f"PG-ASSIST-{now:%Y}-{uuid.uuid4().hex[:10].upper()}"
                token = _tracking_token(secret, record_id, idempotency_key)
                try:
                    encrypted_details = encrypt_value(json.dumps(values, ensure_ascii=False))
                except (ValueError, TypeError):
                    if reservations:
                        _release_hourly_reservations(hourly_limiter, reservations)
                    current_app.logger.error("Assisted onboarding encryption configuration is unavailable.")
                    return _error(
                        "submission_unavailable",
                        "We couldn't send your request. Please try again.",
                        503,
                    )
                record = AssistedOnboardingRequest(
                    id=record_id,
                    reference_number=reference,
                    idempotency_key=idempotency_key,
                    payload_fingerprint=fingerprint,
                    idempotency_client_fingerprint=client_fingerprint,
                    full_name=values["full_name"],
                    work_email=values["work_email"],
                    organization_name=values["organization_name"],
                    status="RECEIVED",
                    encrypted_details=encrypted_details,
                    tracking_token_hash=hashlib.sha256(token.encode("utf-8")).hexdigest(),
                    tracking_expires_at=now + timedelta(days=90),
                    consent_at=now,
                    created_at=now,
                    updated_at=now,
                )
                session.add(record)
                _record_request_event(
                    session,
                    request_id=record_id,
                    event_type="request_received",
                    idempotency_key="request-received",
                    to_status="RECEIVED",
                )
                session.commit()
            else:
                token = _tracking_token(secret, record.id, idempotency_key)
        except IntegrityError:
            session.rollback()
            existing = session.query(AssistedOnboardingRequest).filter_by(
                idempotency_key=idempotency_key,
            ).one_or_none()
            if existing is None:
                if reservations:
                    _release_hourly_reservations(hourly_limiter, reservations)
                current_app.logger.error("Assisted onboarding request persistence failed (integrity error).")
                return _error("submission_unavailable", "We couldn't send your request. Please try again.", 503)
            if (
                existing.payload_fingerprint != fingerprint
                or existing.idempotency_client_fingerprint != client_fingerprint
            ):
                if reservations:
                    _release_hourly_reservations(hourly_limiter, reservations)
                return _error("idempotency_key_conflict", "Refresh the page and try again.", 409)
            record = existing
            token = _tracking_token(secret, existing.id, idempotency_key)
        except SQLAlchemyError as error:
            session.rollback()
            if reservations:
                _release_hourly_reservations(hourly_limiter, reservations)
            current_app.logger.error(
                "Assisted onboarding request persistence failed (error_type=%s).",
                type(error).__name__,
            )
            return _error("submission_unavailable", "We couldn't send your request. Please try again.", 503)
        finally:
            session.close()

        if record is not None:
            notifications_queued = _queue_request_emails(
                session_factory,
                provider,
                record,
                token,
                values,
            )
        return jsonify({
            "status": "received",
            "reference": record.reference_number,
            "tracking_token": token,
            "notifications_queued": notifications_queued,
            "message": "Your assisted onboarding request has been received.",
        }), 201

    @blueprint.post("/public/assisted-requests/status")
    @rate_limit(max_requests_per_minute=20, endpoint_name="assisted_onboarding_tracking", fail_closed=True)
    def track_assisted_request():
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return _error("invalid_request", "Enter your request reference and secure access link.", 400)
        reference = payload.get("reference")
        token = payload.get("tracking_token")
        if (
            not isinstance(reference, str)
            or not re.fullmatch(r"PG-ASSIST-\d{4}-[A-F0-9]{10}", reference)
            or not isinstance(token, str)
            or not re.fullmatch(r"[a-f0-9]{64}", token)
        ):
            return _error("request_unavailable", "This request could not be found.", 404)
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        with session_factory() as session:
            record = session.query(AssistedOnboardingRequest).filter_by(
                reference_number=reference,
            ).one_or_none()
            if record is None or _is_tracking_expired(record) or not hmac.compare_digest(
                record.tracking_token_hash,
                token_hash,
            ):
                return _error("request_unavailable", "This request could not be found.", 404)
            events = session.query(AssistedOnboardingRequestEvent).filter(
                AssistedOnboardingRequestEvent.request_id == record.id,
                AssistedOnboardingRequestEvent.event_type.in_({
                    "request_received",
                    "request_updated",
                    "customer_information_added",
                    "case_created",
                }),
            ).order_by(AssistedOnboardingRequestEvent.created_at.asc()).all()
            return jsonify({
                "reference": record.reference_number,
                "organization_name": record.organization_name,
                "status": record.status,
                "submitted_at": record.created_at.isoformat(),
                "updated_at": record.updated_at.isoformat(),
                "customer_visible_update": record.customer_visible_update,
                "next_action": _status_next_action(record.status),
                "assisted_handoff": _public_assisted_handoff(session, record),
                "timeline": [{
                    "event_type": event.event_type,
                    "from_status": event.from_status,
                    "to_status": event.to_status,
                    "created_at": event.created_at.isoformat(),
                } for event in events],
            }), 200

    @blueprint.post("/public/assisted-requests/tracking-link")
    @rate_limit(max_requests_per_minute=5, endpoint_name="assisted_onboarding_tracking_link", fail_closed=True)
    def request_assisted_tracking_link():
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return _error("invalid_request", "Check the details and try again.", 400)
        reference = payload.get("reference")
        email = _email(payload.get("email"))
        try:
            secret = _tracking_secret()
        except ValueError:
            current_app.logger.error("Assisted onboarding tracking secret is missing or too short.")
            return _error(
                "tracking_link_unavailable",
                "The tracking service is temporarily unavailable.",
                503,
            )
        match = re.fullmatch(r"PG-ASSIST-\d{4}-[A-F0-9]{10}", reference, re.IGNORECASE) if isinstance(reference, str) else None
        if match and email:
            try:
                with session_factory() as session:
                    record = session.query(AssistedOnboardingRequest).filter(
                        AssistedOnboardingRequest.reference_number == reference.upper(),
                        func.lower(AssistedOnboardingRequest.work_email) == email,
                    ).one_or_none()
                if record is not None and not _is_tracking_expired(record):
                    try:
                        reservations, _retry_after = _reserve_hourly_submission(
                            hourly_limiter,
                            client_ip=get_client_ip(request),
                            email=email,
                            idempotency_key=str(uuid.uuid4()),
                            enquiry_type="assisted_tracking_link",
                        )
                    except RuntimeError as error:
                        logger.error(
                            "Assisted onboarding tracking link limiter is unavailable (error_type=%s).",
                            type(error).__name__,
                        )
                        reservations = None
                    if reservations is not None:
                        token = _tracking_token(
                            secret,
                            record.id,
                            record.idempotency_key,
                        )
                        _queue_tracking_link_email(session_factory, provider, record, token)
            except (SQLAlchemyError, ValueError) as error:
                logger.error(
                    "Assisted onboarding tracking link request failed (error_type=%s).",
                    type(error).__name__,
                )
                return _error(
                    "tracking_link_unavailable",
                    "The tracking service is temporarily unavailable.",
                    503,
                )
        return jsonify({
            "message": "If a request matches those details, a secure tracking link will be sent to its contact email.",
        }), 202

    @blueprint.post("/public/assisted-requests/additional-information")
    @rate_limit(max_requests_per_minute=10, endpoint_name="assisted_onboarding_additional_info", fail_closed=True)
    def add_assisted_request_information():
        if not request.is_json:
            return _error("unsupported_media_type", "Send the form as JSON.", 415)
        configured_limit = request.max_content_length
        request.max_content_length = (
            MAX_BODY_BYTES if configured_limit is None else min(configured_limit, MAX_BODY_BYTES)
        )
        try:
            payload = request.get_json(silent=True)
        except RequestEntityTooLarge:
            return _error("request_too_large", "The update is too large.", 413)
        if not isinstance(payload, dict):
            return _error("invalid_request", "Check the information and try again.", 400)
        reference = payload.get("reference")
        token = payload.get("tracking_token")
        message = _clean(payload.get("message"), limit=4000, required=True)
        if (
            not isinstance(reference, str)
            or not re.fullmatch(r"PG-ASSIST-\d{4}-[A-F0-9]{10}", reference)
            or not isinstance(token, str)
            or not re.fullmatch(r"[a-f0-9]{64}", token)
            or not message
        ):
            return _error("invalid_request", "Check the information and try again.", 400)
        raw_key = request.headers.get("Idempotency-Key", "")
        if not IDEMPOTENCY_UUID_PATTERN.fullmatch(raw_key):
            return _error("invalid_idempotency_key", "Reload the tracking page and try again.", 400)
        update_id = str(uuid.UUID(raw_key))
        event_key = f"customer-information:{update_id}"
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        # Bind the normalized message to this authorized request and receipt.
        # A keyed digest avoids adding plaintext or a guessable message hash to the audit log.
        message_fingerprint = hmac.new(
            bytes.fromhex(token),
            f"assisted-customer-update:{reference}:{update_id}:{message}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        with session_factory() as session:
            request_id = None
            try:
                record = session.query(AssistedOnboardingRequest).filter_by(
                    reference_number=reference,
                    tracking_token_hash=token_hash,
                ).with_for_update().one_or_none()
                if record is None or _is_tracking_expired(record) or not hmac.compare_digest(
                    record.tracking_token_hash,
                    token_hash,
                ):
                    return _error("request_unavailable", "This request could not be found.", 404)

                request_id = record.id
                receipt = session.query(AssistedOnboardingRequestEvent).filter_by(
                    request_id=request_id, event_type="customer_information_added", idempotency_key=event_key,
                ).one_or_none()
                if receipt is not None:
                    existing = receipt.details if isinstance(receipt.details, dict) else {}
                    fingerprint = existing.get("message_fingerprint")
                    if not isinstance(fingerprint, str) or not hmac.compare_digest(fingerprint, message_fingerprint):
                        return _error(
                            "idempotency_key_conflict",
                            "This update conflicts with an earlier submission. Refresh before sending a different update.",
                            409,
                        )
                    status = receipt.to_status
                    updated_at = existing["updated_at"]
                    notification_queued = existing.get("notification_queued") is True
                    if not notification_queued:
                        repair_key = f"customer-information-notification-repaired:{update_id}"
                        notification_queued = session.query(AssistedOnboardingRequestEvent.id).filter_by(
                            request_id=record.id, idempotency_key=repair_key,
                        ).first() is not None
                        if not notification_queued and record.status not in CUSTOMER_UPDATE_BLOCKED_STATUSES:
                            notification_queued = _enqueue_customer_update_email(
                                session, provider, record=record, update_id=update_id,
                            )
                            if notification_queued:
                                _record_request_event(
                                    session,
                                    request_id=record.id,
                                    event_type="customer_information_notification_repaired",
                                    idempotency_key=repair_key,
                                )
                            session.commit()
                    return jsonify({
                        "status": status,
                        "updated_at": updated_at,
                        "notification_queued": notification_queued,
                        "idempotent_replay": True,
                    }), 200

                if record.status in CUSTOMER_UPDATE_BLOCKED_STATUSES:
                    return _error("request_closed", "This request is closed. Contact PesaGuard support for help.", 409)
                try:
                    details = json.loads(decrypt_value(record.encrypted_details))
                except (ValueError, TypeError, json.JSONDecodeError):
                    logger.exception("Assisted request details could not be decrypted (request_id=%s).", record.id)
                    return _error("request_unavailable", "This request could not be updated.", 503)
                additional = list(details.get("additional_information") or [])
                submitted_at = _now()
                updated_at = submitted_at.isoformat()
                status = record.status
                additional.append({"message": message, "submitted_at": updated_at})
                details["additional_information"] = additional[-10:]
                record.encrypted_details = encrypt_value(json.dumps(details, ensure_ascii=False))
                record.updated_at = submitted_at
                notification_queued = _enqueue_customer_update_email(session, provider, record=record, update_id=update_id)
                _record_request_event(
                    session,
                    request_id=record.id,
                    event_type="customer_information_added",
                    idempotency_key=event_key,
                    to_status=status,
                    details={
                        "message_length": len(message),
                        "message_fingerprint": message_fingerprint,
                        "updated_at": updated_at,
                        "notification_queued": notification_queued,
                    },
                )
                session.commit()
            except SQLAlchemyError as error:
                session.rollback()
                logger.error(
                    "Assisted request information could not be saved (request_id=%s error_type=%s).",
                    request_id,
                    type(error).__name__,
                )
                return _error("request_unavailable", "This request could not be updated.", 503)
        return jsonify({
            "status": status,
            "updated_at": updated_at,
            "notification_queued": notification_queued,
            "idempotent_replay": False,
        }), 200

    @blueprint.get("/admin/assisted-requests")
    @rate_limit(max_requests_per_minute=60, endpoint_name="admin_assisted_onboarding_requests")
    @require_auth("manage:all_tenants")
    def list_assisted_requests():
        status = str(request.args.get("status") or "").strip().upper()
        if status and status not in REQUEST_STATUSES:
            return _error("invalid_status", "Choose a valid request status.", 400)
        try:
            limit = min(100, max(1, int(request.args.get("limit", "50"))))
            offset = min(100000, max(0, int(request.args.get("offset", "0"))))
        except ValueError:
            return _error("invalid_pagination", "Check the request list filters.", 400)
        with session_factory() as session:
            query = session.query(AssistedOnboardingRequest)
            if status:
                query = query.filter_by(status=status)
            total = query.count()
            rows = query.order_by(
                AssistedOnboardingRequest.created_at.desc(), AssistedOnboardingRequest.id.desc(),
            ).offset(offset).limit(limit).all()
            status_counts = {
                row_status: count
                for row_status, count in session.query(
                    AssistedOnboardingRequest.status,
                    func.count(AssistedOnboardingRequest.id),
                ).group_by(AssistedOnboardingRequest.status).all()
            }
            return jsonify({
                "items": [{
                    "id": item.id,
                    "reference": item.reference_number,
                    "full_name": item.full_name,
                    "email": item.work_email,
                    "organization_name": item.organization_name,
                    "status": item.status,
                    "created_at": item.created_at.isoformat(),
                    "updated_at": item.updated_at.isoformat(),
                    "converted": bool(item.converted_at),
                } for item in rows],
                "total": total,
                "limit": limit,
                "offset": offset,
                "status_counts": status_counts,
            }), 200

    @blueprint.get("/admin/assisted-requests/<request_id>")
    @require_auth("manage:all_tenants")
    def get_assisted_request(request_id: str):
        with session_factory() as session:
            item = session.query(AssistedOnboardingRequest).filter_by(id=request_id).one_or_none()
            if item is None:
                return _error("request_not_found", "This request could not be found.", 404)
            try:
                details = json.loads(decrypt_value(item.encrypted_details))
            except (ValueError, TypeError, json.JSONDecodeError):
                logger.exception("Assisted request details could not be decrypted (request_id=%s).", item.id)
                return _error("request_data_unavailable", "Request details are temporarily unavailable.", 503)
            events = session.query(AssistedOnboardingRequestEvent).filter_by(
                request_id=item.id,
            ).order_by(AssistedOnboardingRequestEvent.created_at.asc()).all()
            case_id = session.query(AssistedOnboardingCase.id).filter_by(source_request_id=item.id).scalar()
            return jsonify({
                "request": {
                    "id": item.id,
                    "reference": item.reference_number,
                    "full_name": item.full_name,
                    "email": item.work_email,
                    "organization_name": item.organization_name,
                    "status": item.status,
                    "customer_visible_update": item.customer_visible_update,
                    "details": details,
                    "created_at": item.created_at.isoformat(),
                    "updated_at": item.updated_at.isoformat(),
                    "converted": bool(item.converted_at),
                    "case_id": case_id,
                },
                "events": [{
                    "event_type": event.event_type,
                    "from_status": event.from_status,
                    "to_status": event.to_status,
                    "actor_user_id": event.actor_user_id,
                    "created_at": event.created_at.isoformat(),
                } for event in events],
            }), 200

    @blueprint.patch("/admin/assisted-requests/<request_id>")
    @require_auth("manage:all_tenants")
    def update_assisted_request(request_id: str):
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return _error("invalid_request_update", "Check the request update and try again.", 400)
        raw_idempotency_key = request.headers.get("Idempotency-Key", "").strip()
        try:
            idempotency_key = str(uuid.UUID(raw_idempotency_key))
        except (ValueError, AttributeError):
            return _error("invalid_idempotency_key", "Refresh the page and try again.", 400)
        requested_status = payload.get("status")
        update = payload.get("customer_visible_update")
        if requested_status is not None and (
            not isinstance(requested_status, str) or requested_status.upper() not in REQUEST_STATUSES
        ):
            return _error("invalid_status", "Choose a valid request status.", 400)
        if update is not None and (not isinstance(update, str) or len(update.strip()) > 1000):
            return _error("invalid_customer_update", "Use 1,000 characters or fewer.", 400)
        if (
            isinstance(requested_status, str)
            and requested_status.upper() in {"APPROVED", "REJECTED", "ON_HOLD"}
            and (not isinstance(update, str) or not update.strip())
        ):
            return _error(
                "decision_update_required",
                "Add a customer-visible explanation for this decision.",
                400,
                {"customer_visible_update": "Add the update that will be shared with the applicant."},
            )
        actor = _principal()
        with session_factory() as session:
            item = session.query(AssistedOnboardingRequest).filter_by(
                id=request_id,
            ).with_for_update().one_or_none()
            if item is None:
                return _error("request_not_found", "This request could not be found.", 404)
            event_key = f"request-update:{idempotency_key}"
            replay = session.query(AssistedOnboardingRequestEvent).filter_by(
                request_id=item.id,
                idempotency_key=event_key,
            ).one_or_none()
            if replay is not None:
                details = replay.details if isinstance(replay.details, dict) else {}
                return jsonify({
                    "reference": item.reference_number,
                    "status": item.status,
                    "notification_queued": details.get("notification_queued") is True,
                    "idempotent_replay": True,
                }), 200
            before = item.status
            prior_update = item.customer_visible_update
            if requested_status:
                status = requested_status.upper()
                if status == "CONVERTED_TO_CASE":
                    return _error("invalid_status", "Convert the request using the case action.", 400)
                if status != before and status not in REQUEST_TRANSITIONS[before]:
                    return _error("invalid_status_transition", "This request cannot move to that status.", 409)
                item.status = status
            if update is not None:
                item.customer_visible_update = update.strip() or None
            changed = before != item.status or prior_update != item.customer_visible_update
            if changed:
                item.updated_at = _now()
            notification_queued = False
            if changed and item.status != "SPAM":
                try:
                    with session.begin_nested():
                        notification_queued = _enqueue_customer_status_email(
                            session,
                            provider,
                            item,
                            update_id=idempotency_key,
                        )
                except (SQLAlchemyError, ValueError) as error:
                    logger.error(
                        "Assisted onboarding status notification could not be queued "
                        "(request_id=%s error_type=%s).",
                        item.id,
                        type(error).__name__,
                    )
            _record_request_event(
                session,
                request_id=item.id,
                event_type="request_updated",
                idempotency_key=event_key,
                actor_user_id=_user_id(actor),
                from_status=before,
                to_status=item.status,
                details={
                    "customer_update_changed": prior_update != item.customer_visible_update,
                    "notification_queued": notification_queued,
                    "decision_reason": (
                        item.customer_visible_update
                        if before != item.status and item.status in {"APPROVED", "REJECTED", "ON_HOLD"}
                        else None
                    ),
                },
            )
            try:
                session.commit()
            except SQLAlchemyError as error:
                session.rollback()
                logger.error(
                    "Assisted request update failed (request_id=%s error_type=%s).",
                    item.id,
                    type(error).__name__,
                )
                return _error("request_update_unavailable", "This request could not be updated.", 503)
            return jsonify({
                "reference": item.reference_number,
                "status": item.status,
                "notification_queued": notification_queued,
                "idempotent_replay": False,
            }), 200

    @blueprint.get("/admin/organizations/matches")
    @require_auth("manage:all_tenants")
    def search_assisted_organization_matches():
        actor = _principal()
        tenant_id = _tenant_id(actor)
        search = str(request.args.get("search") or "").strip()
        if not tenant_id:
            return _error("organization_search_unavailable", "Organization matches are unavailable.", 403)
        if len(search) < 2 or len(search) > 120:
            return _error("invalid_organization_search", "Enter 2 to 120 characters to search.", 400)
        escaped = search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        identity_filters = [Organization.name.ilike(f"%{escaped}%", escape="\\")]
        registration_digest = _registration_digest(search)
        if registration_digest:
            identity_filters.append(
                Organization.registration_number_digest == registration_digest
            )
        with session_factory() as session:
            applications = session.query(OnboardingSubmission.organization_id).filter_by(
                tenant_id=tenant_id,
            )
            existing_cases = session.query(AssistedOnboardingCase.organization_id).filter(
                AssistedOnboardingCase.tenant_id == tenant_id,
                AssistedOnboardingCase.organization_id.isnot(None),
            )
            existing_invites = session.query(OrganizationInvitation.organization_id).filter(
                OrganizationInvitation.tenant_id == tenant_id,
                OrganizationInvitation.organization_id.isnot(None),
                OrganizationInvitation.status.in_(("pending", "accepted")),
            )
            organizations = session.query(Organization).filter(
                Organization.tenant_id == tenant_id,
                Organization.status == "draft",
                Organization.owner_user_id.is_(None),
                or_(*identity_filters),
                ~Organization.id.in_(applications),
                ~Organization.id.in_(existing_cases),
                ~Organization.id.in_(existing_invites),
            ).order_by(Organization.name.asc()).limit(20).all()
            return jsonify({
                "items": [{
                    "id": organization.id,
                    "name": organization.name,
                    "status": organization.status,
                    "onboarding_method": organization.onboarding_method,
                    "registration_number_present": bool(organization.registration_number_digest),
                } for organization in organizations],
            }), 200

    @blueprint.post("/admin/assisted-requests/<request_id>/convert")
    @require_auth("manage:all_tenants")
    def convert_assisted_request(request_id: str):
        payload = request.get_json(silent=True)
        if payload is None:
            payload = {}
        if not isinstance(payload, dict) or set(payload) - {"existing_organization_id"}:
            return _error("invalid_conversion", "Check the organization selection and try again.", 400)
        existing_organization_id = payload.get("existing_organization_id")
        if existing_organization_id is not None and (
            not isinstance(existing_organization_id, str)
            or not existing_organization_id.strip()
            or len(existing_organization_id) > 128
        ):
            return _error("invalid_conversion", "Choose a valid existing organization.", 400)
        existing_organization_id = (
            existing_organization_id.strip()
            if isinstance(existing_organization_id, str)
            else None
        )
        actor = _principal()
        tenant_id = _tenant_id(actor)
        actor_id = _user_id(actor)
        if not tenant_id or not actor_id:
            return _error("request_not_found", "This request could not be converted.", 404)
        try:
            with session_factory() as session:
                with session.begin():
                    item = session.query(AssistedOnboardingRequest).filter_by(
                        id=request_id,
                    ).with_for_update().one_or_none()
                    if item is None:
                        return _error("request_not_found", "This request could not be found.", 404)
                    existing = session.query(AssistedOnboardingCase).filter_by(
                        source_request_id=item.id,
                    ).one_or_none()
                    if existing is not None:
                        return jsonify({"case": _serialize_case(existing, include_details=True)}), 200
                    if item.status not in {"IN_PROGRESS", "APPROVED"}:
                        return _error("request_not_convertible", "This request cannot be converted to a case.", 409)
                    details = json.loads(decrypt_value(item.encrypted_details))
                    registration_digest = _registration_digest(details.get("registration_number"))
                    organization = None
                    if existing_organization_id:
                        organization = session.query(Organization).filter_by(
                            id=existing_organization_id,
                            tenant_id=tenant_id,
                        ).with_for_update().one_or_none()
                        if organization is None:
                            return _error(
                                "organization_match_not_found",
                                "The selected organization could not be found.",
                                404,
                            )
                        if not _organization_available_for_conversion(session, organization):
                            return _error(
                                "organization_match_not_available",
                                "The selected organization already has an owner, application, or active lifecycle.",
                                409,
                            )
                        requested_name_matches = (
                            " ".join(item.organization_name.casefold().split())
                            == " ".join(organization.name.casefold().split())
                        )
                        registration_matches = bool(
                            registration_digest
                            and organization.registration_number_digest == registration_digest
                        )
                        if (
                            organization.registration_number_digest
                            and registration_digest
                            and organization.registration_number_digest != registration_digest
                        ) or not (requested_name_matches or registration_matches):
                            return _error(
                                "organization_match_requires_review",
                                "The selected organization does not match the request identity.",
                                409,
                            )
                        if organization.registration_number_digest is None and registration_digest:
                            organization.registration_number_digest = registration_digest
                        previous_method = organization.onboarding_method
                        organization.onboarding_method = "ASSISTED"
                        organization.updated_at = _now()
                    elif registration_digest:
                        organization = session.query(Organization).filter_by(
                            tenant_id=tenant_id,
                            registration_number_digest=registration_digest,
                        ).with_for_update().one_or_none()
                        if organization is not None and (
                            not _organization_available_for_conversion(session, organization)
                            or organization.onboarding_method != "ASSISTED"
                        ):
                            return _error(
                                "organization_match_requires_review",
                                "A matching organization already exists. Review it before converting this request.",
                                409,
                            )
                    slug = _slug(item.organization_name)
                    if not slug:
                        return _error("request_data_invalid", "The organization name cannot be used to create a case.", 400)
                    if organization is None:
                        same_name = session.query(Organization).filter_by(
                            tenant_id=tenant_id,
                            slug=slug,
                        ).with_for_update().one_or_none()
                        if same_name is not None:
                            return _error(
                                "organization_match_requires_review",
                                "An organization with this name already exists. Review it before converting this request.",
                                409,
                            )
                        organization = Organization(
                            id=f"org_{uuid.uuid4().hex[:12]}",
                            tenant_id=tenant_id,
                            name=item.organization_name,
                            slug=slug,
                            owner_user_id=None,
                            onboarding_method="ASSISTED",
                            registration_number_digest=registration_digest,
                            status="draft",
                            settings={
                                "onboarding_state": {"current_step": "welcome", "activation_status": "DRAFT"},
                                "activation": {"status": "DRAFT"},
                            },
                            created_at=_now(),
                            updated_at=_now(),
                        )
                        session.add(organization)
                        session.flush()
                    case_details = {
                        **details,
                        "organization_name": organization.name,
                        "request_id": item.id,
                        "request_reference": item.reference_number,
                        "administrator_email": item.work_email,
                    }
                    case = AssistedOnboardingCase(
                        id=f"assist_{uuid.uuid4().hex[:20]}",
                        tenant_id=tenant_id,
                        source_request_id=item.id,
                        organization_id=organization.id,
                        assigned_to_user_id=None,
                        created_by_user_id=actor_id,
                        status="open",
                        encrypted_details=encrypt_value(
                            json.dumps(case_details, ensure_ascii=False)
                        ),
                        created_at=_now(),
                        updated_at=_now(),
                    )
                    session.add(case)
                    before = item.status
                    item.status = "CONVERTED_TO_CASE"
                    item.converted_at = _now()
                    item.updated_at = _now()
                    _record_request_event(
                        session,
                        request_id=item.id,
                        event_type="case_created",
                        idempotency_key=f"request-converted:{item.id}",
                        actor_user_id=actor_id,
                        from_status=before,
                        to_status=item.status,
                        details={"case_id": case.id, "organization_id": organization.id},
                    )
                    _event(
                        session,
                        tenant_id=tenant_id,
                        organization_id=organization.id,
                        event_type="assisted_case_created",
                        idempotency_key=f"assisted-case-created:{case.id}",
                        actor_user_id=actor_id,
                        visibility="internal",
                        details={
                            "request_reference": item.reference_number,
                            "existing_organization_linked": bool(existing_organization_id),
                            **({
                                "previous_onboarding_method": previous_method,
                            } if existing_organization_id else {}),
                        },
                    )
                return jsonify({"case": _serialize_case(case, include_details=True)}), 201
        except IntegrityError:
            with session_factory() as session:
                existing = session.query(AssistedOnboardingCase).filter_by(
                    source_request_id=request_id,
                ).one_or_none()
                if existing is not None:
                    return jsonify({"case": _serialize_case(existing, include_details=True)}), 200
            return _error("organization_match_requires_review", "Review the organization record before converting this request.", 409)
        except (ValueError, TypeError, json.JSONDecodeError):
            return _error("request_data_invalid", "Request details could not be read.", 409)
        except SQLAlchemyError as error:
            logger.error(
                "Assisted request conversion failed (request_id=%s error_type=%s).",
                request_id,
                type(error).__name__,
            )
            return _error("case_create_unavailable", "This request could not be converted to a case.", 503)

    return blueprint
