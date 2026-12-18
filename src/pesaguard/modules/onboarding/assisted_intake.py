from __future__ import annotations

import hashlib
import hmac
import html
import io
import json
import logging
import os
import re
import unicodedata
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from auth_rbac import require_auth
from communications.application.email_service import EmailService
from communications.core.enums import CommunicationChannel, CommunicationPriority
from communications.core.interfaces import CommunicationProvider, NotificationRequest
from communications.models import CommunicationNotification, CommunicationOutboxEntry
from communications.outbox import replay_dead_letter
from communications.providers.factory import build_default_provider_for_channel
from flask import Blueprint, current_app, jsonify, request, send_file
from werkzeug.utils import secure_filename
from sqlalchemy import func, or_, text
from pesaguard_backend_pipeline.models import (
    AssistedOnboardingCase,
    AssistedOnboardingRequest,
    AssistedOnboardingRequestEvent,
    OnboardingSubmission,
    Organization,
    OrganizationMembership,
    OrganizationInvitation,
    UserAccount,
)
from pesaguard.modules.identity.auth_rbac import AuthRBAC
from pesaguard.modules.identity.tenant_bootstrap import new_account_tenant_id
from pesaguard.core.config.environment import runtime_environment
from pesaguard.modules.onboarding.registration_number import registration_number_error
from pesaguard.modules.onboarding.workflow_routes import (
    _email,
    _event,
    _now,
    _principal,
    _registration_digest,
    _serialize_case,
    _session_factory,
    _slug,
    _tenant_id,
    _utc_isoformat,
    _user_id,
    _notify,
    _make_organization_and_invitation,
    _create_invited_submission,
    _invitation_email,
)
from public_contact import (
    _release_hourly_reservations,
    _reserve_hourly_submission,
    configured_contact_recipient,
)
from rate_limiter import RateLimiter, rate_limit
from pesaguard.core.security.request_security import get_client_ip
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from pesaguard_backend_pipeline.data_protection import (
    decrypt_document_bytes,
    decrypt_value,
    encrypt_document_bytes,
    encrypt_value,
)
from communications.urls import app_url, public_url
from pesaguard.infrastructure.storage.r2 import R2ConfigurationError, R2ObjectStore, R2StorageError
from pesaguard.modules.support.attachment_scanning import (
    AttachmentMalwareDetected,
    AttachmentScannerUnavailable,
    scan_request_attachment,
)
from pesaguard.workers.notifications.delivery_capabilities import DeliveryCapabilityError

logger = logging.getLogger("pesaguard.assisted_onboarding")
MAX_BODY_BYTES = 32_768
MAX_CERTIFICATE_BYTES = 10 * 1024 * 1024
CERTIFICATE_TYPES = {
    "pdf": ("application/pdf", b"%PDF-"),
    "jpg": ("image/jpeg", b"\xff\xd8\xff"),
    "jpeg": ("image/jpeg", b"\xff\xd8\xff"),
    "png": ("image/png", b"\x89PNG\r\n\x1a\n"),
}
REQUEST_STATUSES = {
    "RECEIVED",
    "CONTACT_PENDING",
    "CONTACTED",
    "IN_PROGRESS",
    "ON_HOLD",
    "APPROVED",
    "REJECTED",
    "CONVERTED_TO_CASE",
    "FULFILLED",
    "CLOSED",
    "CANCELLED",
    "EXPIRED",
    "DUPLICATE",
    "SPAM",
}
REQUEST_TRANSITIONS = {
    "RECEIVED": {
        "CONTACT_PENDING", "CONTACTED", "IN_PROGRESS", "ON_HOLD",
        "CLOSED", "CANCELLED", "DUPLICATE", "SPAM",
    },
    "CONTACT_PENDING": {
        "CONTACTED", "IN_PROGRESS", "ON_HOLD", "CLOSED", "CANCELLED", "DUPLICATE", "SPAM",
    },
    "CONTACTED": {
        "CONTACT_PENDING", "IN_PROGRESS", "ON_HOLD", "CLOSED", "CANCELLED", "DUPLICATE", "SPAM",
    },
    "IN_PROGRESS": {
        "CONTACT_PENDING", "CONTACTED", "ON_HOLD", "APPROVED", "REJECTED", "CLOSED", "CANCELLED",
    },
    "ON_HOLD": {"CONTACT_PENDING", "CONTACTED", "IN_PROGRESS", "CLOSED", "CANCELLED"},
    "APPROVED": {"CONVERTED_TO_CASE", "CLOSED", "CANCELLED"},
    "REJECTED": set(),
    "CONVERTED_TO_CASE": set(),
    "CLOSED": set(),
    "CANCELLED": set(),
    "EXPIRED": set(),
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


def _lock_public_application_identity(session, values: dict[str, Any]) -> None:
    """Serialize matching public applications through commit on production PostgreSQL."""
    bind = session.get_bind()
    if bind is None or bind.dialect.name != "postgresql":
        return
    identities = [f"email:{values['work_email']}"]
    registration_number = values.get("registration_number")
    if registration_number:
        identities.append(f"registration:{_registration_digest(registration_number)}")
    for identity in sorted(identities):
        lock_key = int.from_bytes(
            hashlib.sha256(f"public-application:{identity}".encode("utf-8")).digest()[:8],
            byteorder="big", signed=True,
        )
        session.execute(text("SELECT pg_advisory_xact_lock(:lock_key)"), {"lock_key": lock_key})


def _prepare_approved_organization_access(session, item, details, *, actor_id: str,
                                          duplicate_review_reason: str | None):
    """Create one draft organization and one invitation for an approved public request."""
    if item.possible_duplicate and not duplicate_review_reason:
        raise ValueError("duplicate_review_required")
    if not actor_id:
        raise ValueError("reviewer_unavailable")
    tenant_id = new_account_tenant_id(session)
    organization, invitation, token = _make_organization_and_invitation(
        session,
        tenant_id=tenant_id,
        actor_user_id=actor_id,
        organization_name=item.organization_name,
        administrator_email=item.work_email,
        registration_number=details.get("registration_number"),
        intended_administrator_name=item.full_name,
    )
    case = AssistedOnboardingCase(
        id=f"assist_{uuid.uuid4().hex[:20]}",
        tenant_id=tenant_id,
        source_request_id=item.id,
        organization_id=organization.id,
        assigned_to_user_id=None,
        created_by_user_id=actor_id,
        status="awaiting_administrator",
        encrypted_details=encrypt_value(json.dumps({
            **{key: value for key, value in details.items() if key != "certificate"},
            "request_id": item.id,
            "request_reference": item.reference_number,
            "administrator_email": item.work_email,
        }, ensure_ascii=False)),
        created_at=_now(),
        updated_at=_now(),
    )
    session.add(case)
    session.flush()
    case.invitation_id = invitation.id
    invitation.assisted_case_id = case.id
    submission = _create_invited_submission(
        session,
        tenant_id=tenant_id,
        organization=organization,
        invitation=invitation,
        applicant_user_id=actor_id,
        assisted_case_id=case.id,
    )
    submission.metadata_json = {
        **dict(submission.metadata_json or {}),
        "source_access_request_id": item.id,
        "direct_access": True,
    }
    submission.customer_status_explanation = "Your request is approved. Set up your account using the emailed invitation."
    item.converted_at = _now()
    _record_request_event(
        session, request_id=item.id, event_type="approved_access_prepared",
        idempotency_key=f"approved-access-prepared:{item.id}",
        actor_user_id=actor_id,
        details={
            "organization_id": organization.id,
            "case_id": case.id,
            "invitation_id": invitation.id,
            "application_reference": submission.application_reference,
            **({"duplicate_review_reason": duplicate_review_reason} if duplicate_review_reason else {}),
        },
    )
    return organization, invitation, token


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
        "membership_access",
    }:
        errors["request_type"] = "Choose a valid request type."
        request_type = "assisted_onboarding"
    unified_access = request_type == "access_application" and payload.get("intake_version") == "unified_v1"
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
    requested_role = payload.get(
        "requested_role",
        "analyst" if request_type == "membership_access" else "owner",
    )
    if not isinstance(requested_role, str) or requested_role not in {"owner", "analyst", "auditor"}:
        errors["requested_role"] = "Choose owner, analyst, or auditor."
        requested_role = "owner"
    if request_type == "access_application" and requested_role != "owner":
        errors["requested_role"] = "A new organization access request must start with an owner administrator."
    if request_type == "membership_access" and requested_role not in {"analyst", "auditor"}:
        errors["requested_role"] = "Choose Analyst or Auditor access."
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
    if unified_access and has_used_reconciliation_system is None:
        has_used_reconciliation_system = False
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
    if not job_title and not unified_access:
        errors["job_title"] = "Enter your job title or position."
    if department is None:
        errors["department"] = "Enter a department or team of 120 characters or fewer."
    if not organization_name:
        errors["organization_name"] = "Enter your organization name."
    if unified_access:
        registration_error = registration_number_error(payload.get("registration_number"), country)
        if registration_error:
            errors["registration_number"] = registration_error
    elif not registration_number and request_type in {"assisted_onboarding", "membership_access"}:
        errors["registration_number"] = "Enter your registration number."
    if not organization_type and request_type != "membership_access":
        errors["organization_type"] = "Choose your organization type."
    if not country and request_type != "membership_access":
        errors["country"] = "Enter your country."
    if not county and request_type != "membership_access" and not unified_access:
        errors["county"] = "Enter your county or region."
    if request_type != "membership_access" and has_used_reconciliation_system and not reconciliation_system_details:
        errors["reconciliation_system_details"] = "Tell us which reconciliation system you used."
    if (not description or len(description) < 10) and not unified_access:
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
    if unified_access and assistance is None:
        assistance = []
    if not isinstance(assistance, list) or (request_type != "membership_access" and not unified_access and not assistance):
        errors["assistance"] = "Choose at least one type of assistance."
    elif isinstance(assistance, list) and any(
        not isinstance(item, str) or item not in ASSISTANCE_OPTIONS for item in assistance
    ):
        errors["assistance"] = "Choose valid assistance options."
    if payload.get("consent") is not True:
        errors["consent"] = "Confirm the privacy notice and contact consent to continue."
    if request_type in {"access_application", "membership_access"}:
        if payload.get("terms_acknowledgement") is not True:
            errors["terms_acknowledgement"] = "Confirm that you agree to the Terms of Service."
    if request_type == "access_application":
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
        "job_title": job_title or "",
        "department": department or "",
        "requested_role": requested_role,
        "organization_name": organization_name,
        "trading_name": trading_name,
        "organization_type": organization_type,
        "registration_number": registration_number,
        "country": country,
        "county": county or "",
        "operating_address": operating_address,
        "website": website,
        "organization_size": organization_size,
        "estimated_transaction_volume": transaction_volume,
        "has_used_reconciliation_system": has_used_reconciliation_system,
        "reconciliation_system_details": (
            reconciliation_system_details if has_used_reconciliation_system else ""
        ),
        "assistance": list(dict.fromkeys(assistance)),
        "description": description or "",
        "preferred_contact_time": preferred_contact_time,
        "preferred_meeting_date": preferred_meeting_date,
        "preferred_meeting_time": preferred_meeting_time,
        "additional_notes": additional_notes,
        "terms_acknowledgement": payload.get("terms_acknowledgement") is True,
        "authorized_submission": payload.get("authorized_submission") is True,
        "intake_version": "unified_v1" if unified_access else None,
    }, {}


def _duplicate_fingerprint(secret: bytes, field: str, value: str) -> str | None:
    if not isinstance(value, str):
        return None
    normalized = "".join(
        character
        for character in unicodedata.normalize("NFKC", value).casefold()
        if character.isalnum()
    )
    if not normalized:
        return None
    return hmac.new(
        secret,
        f"assisted-access-duplicate:{field}:{normalized}".encode(),
        hashlib.sha256,
    ).hexdigest()


def _existing_access_account_state(session, email: str) -> dict[str, str] | None:
    """Resolve an existing account to a safe public routing action."""
    account = session.query(UserAccount).filter(
        or_(
            UserAccount.canonical_email == email,
            UserAccount.email == email,
        ),
    ).order_by(UserAccount.created_at.asc()).first()

    if account is not None:
        if account.status == "pending_verification":
            return {
                "code": "email_verification_required",
                "action": "resume_verification",
                "next": "/verify-email",
            }
        if account.status != "active":
            return {
                "code": "account_unavailable",
                "action": "sign_in",
                "next": "/",
            }
        membership = session.query(OrganizationMembership).filter(
            OrganizationMembership.user_id == account.id,
            OrganizationMembership.tenant_id == account.tenant_id,
            OrganizationMembership.active.is_(True),
        ).first()
        if membership is not None:
            return {
                "code": "existing_account",
                "action": "sign_in",
                "next": "/",
            }

        pending_invitation = session.query(OrganizationInvitation).filter(
            func.lower(func.trim(OrganizationInvitation.email)) == email,
            OrganizationInvitation.status == "pending",
            OrganizationInvitation.expires_at > _now(),
        ).first()
        if pending_invitation is not None:
            return {
                "code": "pending_invitation",
                "action": "accept_invitation",
                "next": "/accept-invite",
            }

        attributes = account.attributes if isinstance(account.attributes, dict) else {}
        if attributes.get("onboarding_completed") is not True:
            return {
                "code": "onboarding_incomplete",
                "action": "resume_onboarding",
                "next": "/onboarding",
            }
        return {
            "code": "existing_account",
            "action": "sign_in",
            "next": "/",
        }

    pending_invitation = session.query(OrganizationInvitation).filter(
        func.lower(func.trim(OrganizationInvitation.email)) == email,
        OrganizationInvitation.status == "pending",
        OrganizationInvitation.expires_at > _now(),
    ).first()
    if pending_invitation is not None:
        return {
            "code": "pending_invitation",
            "action": "accept_invitation",
            "next": "/accept-invite",
        }
    return None


def _find_possible_access_duplicate(session, values: dict[str, Any], secret: bytes):
    if values["request_type"] != "access_application":
        return None, None, None

    organization_fingerprint = _duplicate_fingerprint(
        secret,
        "organization",
        values["organization_name"],
    )
    registration_fingerprint = _duplicate_fingerprint(
        secret,
        "registration",
        values.get("registration_number", ""),
    )
    normalized_organization = " ".join(
        unicodedata.normalize("NFKC", values["organization_name"]).casefold().split()
    )
    match_conditions = [
        func.lower(func.trim(AssistedOnboardingRequest.work_email)) == values["work_email"],
        func.lower(func.trim(AssistedOnboardingRequest.organization_name)) == normalized_organization,
    ]
    if organization_fingerprint:
        match_conditions.append(
            AssistedOnboardingRequest.organization_name_fingerprint == organization_fingerprint
        )
    if registration_fingerprint:
        match_conditions.append(
            AssistedOnboardingRequest.registration_number_fingerprint == registration_fingerprint
        )

    candidates = session.query(AssistedOnboardingRequest).filter(
        or_(
            AssistedOnboardingRequest.request_type == "access_application",
            AssistedOnboardingRequest.request_type.is_(None),
        ),
        AssistedOnboardingRequest.status.notin_(("DUPLICATE", "SPAM")),
        or_(*match_conditions),
    ).order_by(AssistedOnboardingRequest.created_at.desc()).limit(10).all()

    for candidate in candidates:
        reasons = []
        if candidate.work_email.strip().casefold() == values["work_email"]:
            reasons.append("email")
        candidate_organization = " ".join(
            unicodedata.normalize("NFKC", candidate.organization_name).casefold().split()
        )
        if (
            candidate_organization == normalized_organization
            or (
                organization_fingerprint
                and candidate.organization_name_fingerprint == organization_fingerprint
            )
        ):
            reasons.append("organization_name")
        if (
            registration_fingerprint
            and candidate.registration_number_fingerprint == registration_fingerprint
        ):
            reasons.append("registration_number")
        if reasons:
            return {
                "reference": candidate.reference_number,
                "reasons": reasons,
                "status": candidate.status,
            }, organization_fingerprint, registration_fingerprint
    return None, organization_fingerprint, registration_fingerprint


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


def _encrypted_notification_retry_payload(messages: list[dict[str, Any]]) -> str:
    return encrypt_value(json.dumps(messages, ensure_ascii=False))


def _request_phone_for_admin_list(item: AssistedOnboardingRequest) -> str | None:
    try:
        details = json.loads(decrypt_value(item.encrypted_details))
    except (ValueError, TypeError, json.JSONDecodeError):
        return None
    phone = details.get("phone") if isinstance(details, dict) else None
    return phone.strip() if isinstance(phone, str) and phone.strip() else None


def _status_notification_fingerprint(status: str, customer_update: str | None) -> str:
    return hashlib.sha256(
        f"{status}\0{customer_update or ''}".encode("utf-8")
    ).hexdigest()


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
        "CANCELLED": "This request was cancelled. Contact PesaGuard support if you need help.",
        "EXPIRED": "This request expired after 30 days without activity. Submit a new request or contact PesaGuard support.",
        "DUPLICATE": "This request was marked as a duplicate. Contact PesaGuard support if that is incorrect.",
        "SPAM": "Contact PesaGuard support if you believe this status is incorrect.",
    }.get(status, "PesaGuard Operations will contact you about the next steps.")


def _request_next_action(item: AssistedOnboardingRequest) -> str:
    if item.request_type == "membership_access":
        return {
            "RECEIVED": "The organization administrator will review your request. You will receive an email with the decision.",
            "CONTACT_PENDING": "The organization administrator needs more information. Read the latest email and provide the requested details.",
            "CONTACTED": "Follow the instructions sent by the organization administrator.",
            "IN_PROGRESS": "The organization administrator is reviewing your request.",
            "ON_HOLD": "The organization administrator requested more information. Read the latest update and respond securely.",
            "APPROVED": "Your request was approved. Accept the invitation sent to your email to activate workspace access.",
            "FULFILLED": "You accepted the invitation and your workspace membership is active. Sign in to continue.",
            "REJECTED": "The organization administrator declined your request. Read the latest email for the reason.",
            "CLOSED": "This request is closed. Contact the organization administrator if you need help.",
            "CANCELLED": "This request was cancelled. Contact the organization administrator if you need help.",
            "EXPIRED": "This request expired. Contact the organization administrator to ask about submitting a new request.",
        }.get(item.status, "Check your email for the latest update from the organization administrator.")
    return _status_next_action(item.status)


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


def _queue_request_emails(
    session_factory: Callable[[], Any],
    provider: CommunicationProvider,
    record: AssistedOnboardingRequest,
    tracking_token: str,
    request_values: dict[str, Any],
    *,
    include_operations: bool = True,
) -> bool:
    track_url = public_url(
        "/assisted-onboarding/track",
        query={"reference": record.reference_number},
        fragment={"token": tracking_token},
    )
    admin_url = _operations_request_url(record.reference_number)
    operations_action = (
        f"Review request: {admin_url}"
        if admin_url
        else f"Review request {record.reference_number} in the Operations workspace."
    )
    operations_action_markup = (
        f'<p><a href="{html.escape(admin_url, quote=True)}">Review request</a></p>'
        if admin_url
        else (
            "<p>Review request "
            f"<strong>{html.escape(record.reference_number)}</strong>.</p>"
        )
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
    is_access_application = request_values.get("request_type") == "access_application"
    request_label = "organization access application" if is_access_application else "assisted onboarding request"
    duplicate_notice_text = ""
    duplicate_notice_markup = ""
    if record.possible_duplicate and record.duplicate_reference:
        duplicate_notice_text = (
            "\n\nPossible duplicate flagged for Operations review. "
            f"Matching request: {record.duplicate_reference}"
        )
        duplicate_notice_markup = (
            "<p><strong>Possible duplicate:</strong> flagged for Operations review. "
            f"Matching request: {html.escape(record.duplicate_reference)}</p>"
        )
    confirmation_sentence = (
        "Your request has been received. The PesaGuard team will review your request and contact you "
        "using your preferred contact method."
        if not is_access_application
        else "Your organization access application has been received. The PesaGuard team will review it "
        "and contact you using your preferred contact method."
    )
    messages = [
        {
            "recipient": recipient or None,
            "recipient_source": "assisted_operations" if not recipient else None,
            "subject": f"New PesaGuard {request_label}: {record.reference_number}",
            "text": (
                f"New PesaGuard {request_label}\n\nReference: {record.reference_number}\n"
                f"Organization: {record.organization_name}\nContact: {record.full_name}\n"
                f"Email: {record.work_email}{duplicate_notice_text}\n\n"
                f"{operations_action}"
            ),
            "markup": (
                f"<h2>New PesaGuard {html.escape(request_label)}</h2>"
                f"<p><strong>Reference:</strong> {html.escape(record.reference_number)}</p>"
                f"<p><strong>Organization:</strong> {html.escape(record.organization_name)}</p>"
                f"<p><strong>Contact:</strong> {html.escape(record.full_name)}</p>"
                f"<p><strong>Email:</strong> {html.escape(record.work_email)}</p>"
                f"{duplicate_notice_markup}"
                f"{operations_action_markup}"
            ),
            "purpose": "assisted_onboarding_operations_request",
            "idempotency_key": f"assisted-request:{record.id}:operations",
            "reply_to": "support@pesaguard.co.ke",
        },
        {
            "recipient": record.work_email,
            "recipient_source": None,
            "subject": f"We received your PesaGuard {'access application' if is_access_application else 'request'} {record.reference_number}",
            "text": (
                f"Hello {record.full_name},\n\n"
                f"{confirmation_sentence}\n\n"
                f"Reference: {record.reference_number}\n\n"
                f"Request summary:\n{summary_text}\n\n"
                f"Track My Request: {track_url}\n\n"
                "Approval is required before tenant dashboard access is available.\n\nPesaGuard"
            ),
            "markup": (
                f"<p>Hello {html.escape(record.full_name)},</p>"
                f"<p>{html.escape(confirmation_sentence)}</p>"
                f"<p>Reference: <strong>{html.escape(record.reference_number)}</strong></p>"
                f"<h3>Request summary</h3><ul>{summary_markup}</ul>"
                f'<p><a href="{html.escape(track_url, quote=True)}" style="display:inline-block;background:#2cb34a;color:#15392d;padding:12px 20px;border-radius:8px;font-weight:700;text-decoration:none;">Track My Request</a></p>'
                "<p>Approval is required before tenant dashboard access is available.</p><p>PesaGuard</p>"
            ),
            "purpose": "assisted_onboarding_request_acknowledgement",
            "idempotency_key": f"assisted-request:{record.id}:requester",
            "reply_to": "support@pesaguard.co.ke",
        },
    ]

    queued = True
    with session_factory() as session:
        try:
            if not record.work_email.strip():
                queued = False
            else:
                from communications.email_catalog import _queue_catalog_email

                if is_access_application:
                    key = "organization_application_submitted"
                    details = {
                        "organization_name": record.organization_name,
                        "application_id": record.reference_number,
                        "request_reference": record.reference_number,
                        "requested_role": str(
                            request_values.get("requested_role", "owner"),
                        ).replace("_", " ").title(),
                        "access_request_reason": request_values.get("description") or "Not provided",
                        "application_owner": record.full_name,
                        "request_type": "Access application",
                        **{
                            field: value.strip()
                            for field in ("trading_name", "department", "operating_address")
                            if isinstance((value := request_values.get(field)), str) and value.strip()
                        },
                        "submission_timestamp": _utc_isoformat(record.created_at),
                        "submission_date": _utc_isoformat(record.created_at)[:10],
                        "organization_profile_summary": (
                            f"{request_values['organization_type']} in "
                            f"{request_values['county']}, {request_values['country']}."
                        ),
                        "document_submission_status": (
                            "Registration certificate received; pending verification."
                            if request_values.get("certificate_sha256")
                            else "Not submitted at access-application intake."
                        ),
                        "m_pesa_configuration_status": "Not configured; optional during onboarding.",
                        "current_application_status": "Under review",
                        "next_steps": (
                            "PesaGuard's onboarding team will review your organization details. "
                            + (
                                "Registration certificate received; pending verification. "
                                if request_values.get("certificate_sha256") else ""
                            )
                            + "You will receive an email when a decision is made or if additional information is required. "
                            "Submitting an application does not activate a workspace. Access is available after approval and completion of the owner invitation process."
                        ),
                    }
                    template_variables = {"organization_name": record.organization_name}
                    recipient_digest = hashlib.sha256(
                        record.work_email.strip().lower().encode("utf-8")
                    ).hexdigest()[:32]
                    idempotency_key = (
                        f"email-catalog:organization-application-submitted:{record.id}:{recipient_digest}"
                    )
                else:
                    key = "assisted_onboarding_confirmation"
                    details = {
                        "requester_s_name": record.full_name,
                        "organization_name": record.organization_name,
                        "request_reference": record.reference_number,
                        "submission_timestamp": _utc_isoformat(record.created_at),
                        "summary_of_requested_assistance": (
                            dict(_request_summary_fields(request_values)).get(
                                "Assistance requested"
                            )
                            or "General onboarding guidance"
                        ),
                        "confirmation_that_the_request_was_received": (
                            "Your request was received and recorded."
                        ),
                        "explanation_of_the_next_review_step": (
                            "The PesaGuard team will review the request and contact you."
                        ),
                    }
                    template_variables = {}
                    recipient_digest = hashlib.sha256(
                        record.work_email.strip().lower().encode("utf-8")
                    ).hexdigest()[:32]
                    idempotency_key = (
                        f"email-catalog:assisted-confirmation:{record.id}:{recipient_digest}"
                    )
                notification = _queue_catalog_email(
                    session,
                    key=key,
                    tenant_id="public",
                    event_id=record.id,
                    recipient=record.work_email.strip().lower(),
                    recipient_name=record.full_name,
                    action_url=track_url,
                    details=details,
                    template_variables=template_variables,
                    event_timestamp=_utc_isoformat(record.created_at),
                    test_mode=False,
                    idempotency_key=idempotency_key,
                )
                if notification is None:
                    queued = False
            session.commit()
            if include_operations and is_access_application:
                operations_recipient = _email(recipient)
                if not operations_recipient:
                    raise ValueError("No valid Operations notification recipient is configured.")
                operations_message = messages[0]
                _enqueue_email(
                    session,
                    provider,
                    recipient=operations_recipient,
                    subject=operations_message["subject"],
                    text=operations_message["text"],
                    markup=operations_message["markup"],
                    purpose=operations_message["purpose"],
                    idempotency_key=operations_message["idempotency_key"],
                    reply_to=operations_message["reply_to"],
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
                        details={
                            "reason": "outbox_unavailable",
                            "retry_payload_encrypted": _encrypted_notification_retry_payload(messages),
                        },
                    )
                    failure_session.commit()
            except SQLAlchemyError as audit_error:
                logger.error(
                    "Assisted onboarding notification failure could not be audited (request_id=%s error_type=%s).",
                    record.id,
                    type(audit_error).__name__,
                )
    return queued


def _queue_assisted_request_catalog_email(session, record, values: dict[str, Any]) -> int:
    request_type = values.get("request_type")
    if request_type == "access_application":
        key = "new_organization_submission"
        action_url = _catalog_admin_action_url(key, record.reference_number)
        details = {
            "application_id": record.reference_number,
            "request_reference": record.reference_number,
            "organization_name": record.organization_name,
            "organization_type": values["organization_type"],
            "owner_name": record.full_name,
            "owner_email": record.work_email,
            "applicant_full_name": record.full_name,
            "applicant_email": record.work_email,
            "phone_number": values["phone"],
            "requested_role": values.get("requested_role", "owner"),
            "job_title": values.get("job_title") or "Not provided",
            "department": values.get("department") or "Not provided",
            "preferred_contact_method": values.get("preferred_contact_method") or "Not provided",
            "access_request_reason": values.get("description") or "Not provided",
            "contact_information": (
                f"{values['phone']}; {values['work_email']}; "
                f"{values['county']}, {values['country']}"
            ),
            "submission_timestamp": _utc_isoformat(record.created_at),
            "document_verification_status": (
                "Registration certificate received; pending verification."
                if values.get("certificate_sha256")
                else "Not submitted at access-application intake."
            ),
            "m_pesa_configuration_status": "Not configured; optional during onboarding.",
            "current_review_status": "SUBMITTED",
            "submission_status": "SUBMITTED",
            "available_actions": "Review request; request additional information; approve request; reject request.",
        }
        if record.possible_duplicate and record.duplicate_reference:
            details.update({
                "possible_duplicate_notice": "Possible duplicate flagged for Operations review.",
                "matching_request_reference": record.duplicate_reference,
                "duplicate_match_reasons": record.duplicate_match_reasons or [],
            })
        template_variables = {"organization_name": record.organization_name}
    elif request_type == "assisted_onboarding":
        key = "assisted_onboarding_request_received"
        action_url = _catalog_admin_action_url(key, record.reference_number)
        assistance_summary = dict(_request_summary_fields(values)).get(
            "Assistance requested",
        )
        description = values["description"]
        if len(description) > 2_000:
            description = description[:1_997].rstrip() + "..."
        details = {
            "request_id": record.reference_number,
            "organization_name": record.organization_name,
            "contact_person_s_name": record.full_name,
            "contact_email": record.work_email,
            "organization_category": values["organization_type"],
            "request_description": description,
            "requested_assistance": assistance_summary or "General onboarding guidance",
            "submission_timestamp": _utc_isoformat(record.created_at),
            "current_request_status": record.status,
            "contact_telephone_if_provided": values["phone"],
        }
        template_variables = {"organization_name": record.organization_name}
    else:
        return 0

    from communications.email_catalog import queue_catalog_email_for_platform_admins

    queued = queue_catalog_email_for_platform_admins(
        session,
        key=key,
        event_id=record.id,
        action_url=action_url,
        details=details,
        event_timestamp=_utc_isoformat(record.created_at),
        idempotency_key_prefix=f"email-catalog:{key}:{record.id}",
        template_variables=template_variables,
        **({
            "in_app_title": "New organization access request",
            "in_app_message": (
                f"{record.reference_number} · {record.organization_name} is awaiting review."
            ),
        } if request_type == "access_application" else {}),
    )
    if queued == 0:
        logger.warning(
            "No verified platform administrator received onboarding catalog email "
            "(request_id=%s template=%s).",
            record.id,
            key,
        )
    return queued


def _queue_access_request_in_app_notifications(session, record) -> int:
    """Notify verified platform administrators through the existing in-app inbox."""
    if record.request_type != "access_application":
        return 0
    accounts = session.query(UserAccount).filter_by(status="active").all()
    queued = 0
    for account in accounts:
        roles = AuthRBAC.normalize_roles(account.roles)
        attributes = account.attributes if isinstance(account.attributes, dict) else {}
        if (
            not AuthRBAC.has_role(account, "super-admin")
            or not AuthRBAC.has_permission_for_roles(roles, "manage:all_tenants")
            or attributes.get("email_verified") is not True
        ):
            continue
        _notify(
            session,
            tenant_id=account.tenant_id,
            user_id=account.id,
            organization_id=None,
            notification_type="organization_access_request_submitted",
            title="New organization access request",
            message=f"{record.organization_name} submitted request {record.reference_number} for Super Admin review.",
            href=f"/onboarding/access-requests?reference={record.reference_number}",
            idempotency_key=f"access-request-submitted:{record.id}:{account.id}",
        )
        queued += 1
    return queued


def _catalog_admin_action_url(key: str, reference: str) -> str:
    operations_url = _operations_request_url(reference)
    if operations_url is not None:
        return operations_url
    from communications.email_catalog import catalog_admin_action_url

    return catalog_admin_action_url(key, reference=reference)


def _operations_request_url(reference: str) -> str | None:
    from communications.email_catalog import catalog_admin_action_url

    try:
        return catalog_admin_action_url("assisted_onboarding_request_received", reference=reference)
    except ValueError:
        logger.error("Operations app origin is invalid; request email will omit its link.")
        return None


def _queue_customer_update_email(
    session_factory: Callable[[], Any],
    provider: CommunicationProvider,
    *,
    request_id: str,
    reference: str,
    organization_name: str,
    update_id: str,
) -> bool:
    admin_url = _operations_request_url(reference)
    operations_action = (
        f"Open the Operations workspace: {admin_url}"
        if admin_url
        else f"Open the Operations workspace and search for request {reference}."
    )
    operations_action_markup = (
        f'<p><a href="{html.escape(admin_url, quote=True)}">Open the Operations workspace</a></p>'
        if admin_url
        else (
            "<p>Open the Operations workspace and search for request "
            f"<strong>{html.escape(reference)}</strong>.</p>"
        )
    )
    recipient = (
        os.getenv("ASSISTED_ONBOARDING_NOTIFICATION_EMAIL", "").strip()
        or configured_contact_recipient("sales")
    )
    message = {
        "recipient": recipient or None,
        "recipient_source": "assisted_operations" if not recipient else None,
        "subject": f"Customer added information: {reference}",
        "text": (
            f"New customer information was added to assisted onboarding request {reference} "
            f"for {organization_name}.\n\n{operations_action}"
        ),
        "markup": (
            "<h2>Customer added information</h2>"
            f"<p>New information was added to request <strong>{html.escape(reference)}</strong> "
            f"for {html.escape(organization_name)}.</p>"
            f"{operations_action_markup}"
        ),
        "purpose": "assisted_onboarding_customer_update",
        "idempotency_key": f"assisted-request:{request_id}:customer-update:{update_id}",
        "reply_to": "support@pesaguard.co.ke",
    }
    if not recipient:
        logger.error(
            "Assisted onboarding update recipient is not configured (request_id=%s).",
            request_id,
        )
        try:
            with session_factory() as session:
                _record_request_event(
                    session,
                    request_id=request_id,
                    event_type="notification_enqueue_failed",
                    idempotency_key=f"assisted-request:{request_id}:customer-update:{update_id}:recipient-missing",
                    details={
                        "purpose": "assisted_onboarding_customer_update",
                        "reason": "recipient_not_configured",
                        "retry_payload_encrypted": _encrypted_notification_retry_payload([message]),
                    },
                )
                session.commit()
        except SQLAlchemyError as error:
            logger.error(
                "Assisted onboarding notification failure could not be audited (request_id=%s error_type=%s).",
                request_id,
                type(error).__name__,
            )
        return False
    try:
        with session_factory() as session:
            _enqueue_email(
                session,
                provider,
                recipient=message["recipient"],
                subject=message["subject"],
                text=message["text"],
                markup=message["markup"],
                purpose=message["purpose"],
                idempotency_key=message["idempotency_key"],
                reply_to=message["reply_to"],
            )
            session.commit()
        return True
    except (SQLAlchemyError, ValueError) as error:
        logger.error(
            "Assisted onboarding update notification could not be queued (request_id=%s error_type=%s).",
            request_id,
            type(error).__name__,
        )
        try:
            with session_factory() as session:
                _record_request_event(
                    session,
                    request_id=request_id,
                    event_type="notification_enqueue_failed",
                    idempotency_key=f"assisted-request:{request_id}:customer-update:{update_id}:failed",
                    details={
                        "purpose": "assisted_onboarding_customer_update",
                        "reason": "outbox_unavailable",
                        "retry_payload_encrypted": _encrypted_notification_retry_payload([message]),
                    },
                )
                session.commit()
        except SQLAlchemyError as audit_error:
            logger.error(
                "Assisted onboarding notification failure could not be audited (request_id=%s error_type=%s).",
                request_id,
                type(audit_error).__name__,
            )
        return False


def _customer_status_email_payload(
    item: AssistedOnboardingRequest,
    *,
    update_id: str,
) -> dict[str, Any] | None:
    if item.status == "SPAM":
        return None
    try:
        token = _tracking_token(_tracking_secret(), item.id, item.idempotency_key)
    except ValueError as error:
        logger.error(
            "Assisted onboarding status notification is unavailable (request_id=%s error_type=%s).",
            item.id,
            type(error).__name__,
        )
        return None
    track_url = public_url(
        "/assisted-onboarding/track",
        query={"reference": item.reference_number},
        fragment={"token": token},
    )
    update = item.customer_visible_update or _request_next_action(item)
    status_label = item.status.replace("_", " ")
    is_access_application = item.request_type == "access_application"
    if is_access_application and item.status == "APPROVED":
        subject = f"Your PesaGuard access application was approved: {item.reference_number}"
        introduction = "Your organization access application was approved."
        next_step = (
            "Check your email for a separate, secure invitation. Open its link to set up "
            "your account. Dashboard access begins only after account setup and workspace activation."
        )
    elif is_access_application and item.status == "REJECTED":
        subject = f"Decision on your PesaGuard access application: {item.reference_number}"
        introduction = "Your organization access application was not approved."
        next_step = (
            "Review the decision below. If you need clarification or want to discuss "
            "a new application, contact support and quote your reference."
        )
    elif is_access_application:
        subject = f"Update on your PesaGuard access application {item.reference_number}"
        introduction = "PesaGuard updated your organization access application."
        next_step = "View your application status for the latest review progress."
    else:
        subject = f"Update on your PesaGuard request {item.reference_number}"
        introduction = "PesaGuard Operations updated your assisted onboarding request."
        next_step = "Track your request for the latest status."
    action_label = "View application status" if is_access_application else "Track your request securely"
    support_url = public_url("/contact") if is_access_application and item.status == "REJECTED" else None
    support_action_text = f"\nContact support: {support_url}\n" if support_url else ""
    support_action_markup = (
        f'<p><a href="{html.escape(support_url, quote=True)}">Contact support</a></p>'
        if support_url else ""
    )
    return {
        "recipient": item.work_email,
        "recipient_source": None,
        "subject": subject,
        "text": (
            f"Hello {item.full_name},\n\n"
            f"{introduction}\nStatus: {status_label}\n\n{update}\n\n"
            f"{next_step}\n\n{action_label}: {track_url}\n"
            f"{support_action_text}\nPesaGuard"
        ),
        "markup": (
            f"<p>Hello {html.escape(item.full_name)},</p>"
            f"<p>{html.escape(introduction)}</p>"
            f"<p><strong>Status:</strong> {html.escape(status_label)}</p>"
            f"<p>{html.escape(update)}</p>"
            f"<p>{html.escape(next_step)}</p>"
            f'<p><a href="{html.escape(track_url, quote=True)}">{html.escape(action_label)}</a></p>'
            f"{support_action_markup}"
            "<p>PesaGuard</p>"
        ),
        "purpose": "assisted_onboarding_request_status_update",
        "idempotency_key": f"assisted-request:{item.id}:review:{update_id}",
        "reply_to": "support@pesaguard.co.ke",
    }


def _enqueue_customer_status_email(
    session,
    provider: CommunicationProvider,
    item: AssistedOnboardingRequest,
    *,
    update_id: str,
    message: dict[str, Any] | None = None,
) -> bool:
    message = message or _customer_status_email_payload(item, update_id=update_id)
    if message is None:
        return False
    _enqueue_email(
        session,
        provider,
        recipient=message["recipient"],
        subject=message["subject"],
        text=message["text"],
        markup=message["markup"],
        purpose=message["purpose"],
        idempotency_key=message["idempotency_key"],
        reply_to=message["reply_to"],
    )
    return True


ACCESS_REQUEST_EXPIRY_DAYS = 30
_EXPIRABLE_REQUEST_STATUSES = (
    "RECEIVED", "CONTACT_PENDING", "CONTACTED", "IN_PROGRESS", "ON_HOLD",
)


def expire_stale_assisted_requests(
    session_factory,
    *,
    now: datetime | None = None,
    provider: CommunicationProvider | None = None,
) -> int:
    """Expire inactive requests awaiting review or applicant information.

    Approved requests are excluded because their invitation has its own expiry,
    resend, and revocation lifecycle. Row locks make repeated scheduler cycles safe.
    """
    current_time = now or _now()
    if current_time.tzinfo is None or current_time.utcoffset() is None:
        current_time = current_time.replace(tzinfo=timezone.utc)
    else:
        current_time = current_time.astimezone(timezone.utc)
    cutoff = current_time - timedelta(days=ACCESS_REQUEST_EXPIRY_DAYS)
    provider = provider or build_default_provider_for_channel(CommunicationChannel.EMAIL)
    expired_count = 0
    with session_factory() as session:
        query = session.query(AssistedOnboardingRequest).filter(
            AssistedOnboardingRequest.status.in_(_EXPIRABLE_REQUEST_STATUSES),
            AssistedOnboardingRequest.updated_at <= cutoff,
        ).order_by(AssistedOnboardingRequest.updated_at.asc()).limit(100)
        try:
            rows = query.with_for_update(skip_locked=True).all()
        except TypeError:
            rows = query.with_for_update().all()
        for item in rows:
            previous_status = item.status
            last_activity_at = item.updated_at
            item.status = "EXPIRED"
            item.expired_at = current_time
            item.updated_at = current_time
            item.customer_visible_update = (
                "This request expired after 30 days without activity. "
                "You may submit a new request or contact support@pesaguard.co.ke for help."
            )
            update_id = f"expired:{current_time.date().isoformat()}"
            _record_request_event(
                session,
                request_id=item.id,
                event_type="request_expired",
                idempotency_key=f"assisted-request:{item.id}:{update_id}",
                from_status=previous_status,
                to_status="EXPIRED",
                details={
                    "reason": "inactive_for_30_days",
                    "last_activity_at": last_activity_at.isoformat(),
                    "expired_at": current_time.isoformat(),
                },
            )
            _enqueue_customer_status_email(
                session,
                provider,
                item,
                update_id=update_id,
            )
            expired_count += 1
        if expired_count:
            session.commit()
    return expired_count


def _queue_tracking_link_email(
    session_factory: Callable[[], Any],
    provider: CommunicationProvider,
    item: AssistedOnboardingRequest,
    tracking_token: str,
) -> bool:
    track_url = public_url(
        "/assisted-onboarding/track",
        query={"reference": item.reference_number},
        fragment={"token": tracking_token},
    )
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
                    f'<p><a href="{html.escape(track_url, quote=True)}">Track your request securely</a></p>'
                    "<p>If you did not request this link, you can ignore this message.</p><p>PesaGuard</p>"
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


_OPEN_MEMBERSHIP_REQUEST_STATUSES = {
    "RECEIVED",
    "CONTACT_PENDING",
    "CONTACTED",
    "IN_PROGRESS",
    "ON_HOLD",
    "APPROVED",
}


def _resolve_membership_access_context(session, values: dict[str, Any]) -> dict[str, Any]:
    registration_digest = _registration_digest(values.get("registration_number"))
    normalized_name = " ".join(
        unicodedata.normalize("NFKC", values["organization_name"]).casefold().split()
    )
    matching_organizations = session.query(Organization).filter(
        Organization.registration_number_digest == registration_digest,
        func.lower(func.trim(Organization.name)) == normalized_name,
    ).with_for_update().all() if registration_digest else []
    organization = matching_organizations[0] if len(matching_organizations) == 1 else None
    if organization is None:
        return {"outcome": "organization_unavailable"}
    if str(organization.status or "").strip().lower() != "active":
        return {
            "outcome": "organization_unavailable",
            "organization_name": organization.name,
        }

    tenant_id = organization.tenant_id
    email = values["work_email"]
    account = session.query(UserAccount).filter(
        UserAccount.tenant_id == tenant_id,
        or_(
            func.lower(func.trim(UserAccount.email)) == email,
            func.lower(func.trim(UserAccount.canonical_email)) == email,
        ),
    ).with_for_update().one_or_none()
    any_account = session.query(UserAccount.id).filter(
        or_(
            func.lower(func.trim(UserAccount.email)) == email,
            func.lower(func.trim(UserAccount.canonical_email)) == email,
        ),
    ).first()
    if account is None and any_account is not None:
        return {
            "outcome": "account_recovery",
            "organization_id": organization.id,
            "organization_name": organization.name,
        }
    if account is not None and account.status != "active":
        return {
            "outcome": "account_recovery",
            "organization_id": organization.id,
            "organization_name": organization.name,
        }

    owner_ids = {organization.owner_user_id} if organization.owner_user_id else set()
    owner_ids.update(
        user_id for (user_id,) in session.query(OrganizationMembership.user_id).filter_by(
            tenant_id=tenant_id,
            organization_id=organization.id,
            role="owner",
            active=True,
        ).all()
    )
    owners = session.query(UserAccount).filter(
        UserAccount.tenant_id == tenant_id,
        UserAccount.id.in_(owner_ids or {"__no_owner__"}),
        UserAccount.status == "active",
    ).all()
    if not any(
        isinstance(owner.attributes, dict)
        and owner.attributes.get("email_verified") is True
        and _email(owner.email)
        for owner in owners
    ):
        return {
            "outcome": "admin_unavailable",
            "organization_id": organization.id,
            "organization_name": organization.name,
        }

    if account is not None:
        attributes = account.attributes if isinstance(account.attributes, dict) else {}
        if attributes.get("email_verified") is not True:
            return {
                "outcome": "email_verification_required",
                "organization_id": organization.id,
                "organization_name": organization.name,
            }
        membership = session.query(OrganizationMembership.id).filter_by(
            tenant_id=tenant_id,
            organization_id=organization.id,
            user_id=account.id,
            active=True,
        ).first()
        if membership is not None:
            return {
                "outcome": "already_member",
                "organization_id": organization.id,
                "organization_name": organization.name,
            }
        linked_organization_id = str(attributes.get("organization_id") or "").strip()
        if linked_organization_id and linked_organization_id != organization.id:
            return {
                "outcome": "account_recovery",
                "organization_id": organization.id,
                "organization_name": organization.name,
            }

    now = _now()
    pending_invitation = session.query(OrganizationInvitation).filter(
        OrganizationInvitation.tenant_id == tenant_id,
        OrganizationInvitation.organization_id == organization.id,
        func.lower(func.trim(OrganizationInvitation.email)) == email,
        OrganizationInvitation.invitation_type == "team",
        OrganizationInvitation.status == "pending",
        OrganizationInvitation.expires_at > now,
    ).with_for_update().first()
    if pending_invitation is not None:
        return {
            "outcome": "pending_invitation",
            "organization_id": organization.id,
            "organization_name": organization.name,
            "invitation_id": pending_invitation.id,
        }

    pending_request = session.query(AssistedOnboardingRequest).filter(
        AssistedOnboardingRequest.requested_organization_id == organization.id,
        func.lower(func.trim(AssistedOnboardingRequest.work_email)) == email,
        AssistedOnboardingRequest.request_type == "membership_access",
        AssistedOnboardingRequest.status.in_(_OPEN_MEMBERSHIP_REQUEST_STATUSES),
    ).with_for_update().first()
    if pending_request is not None:
        return {
            "outcome": "pending_request",
            "organization_id": organization.id,
            "organization_name": organization.name,
            "request_id": pending_request.id,
            "request_reference": pending_request.reference_number,
            "request_idempotency_key": pending_request.idempotency_key,
        }

    rejected_request = session.query(AssistedOnboardingRequest).filter(
        AssistedOnboardingRequest.requested_organization_id == organization.id,
        func.lower(func.trim(AssistedOnboardingRequest.work_email)) == email,
        AssistedOnboardingRequest.request_type == "membership_access",
        AssistedOnboardingRequest.status == "REJECTED",
    ).order_by(AssistedOnboardingRequest.updated_at.desc()).with_for_update().first()
    if rejected_request is not None and not rejected_request.resubmission_allowed:
        return {
            "outcome": "resubmission_not_allowed",
            "organization_id": organization.id,
            "organization_name": organization.name,
            "request_id": rejected_request.id,
            "request_reference": rejected_request.reference_number,
        }

    return {
        "outcome": None,
        "organization": organization,
        "organization_id": organization.id,
        "tenant_id": tenant_id,
        "account": account,
        "owners": owners,
    }


def _queue_membership_access_outcome_email(
    session_factory: Callable[[], Any],
    provider: CommunicationProvider,
    values: dict[str, Any],
    context: dict[str, Any],
    secret: bytes,
) -> bool:
    outcome = context["outcome"]
    organization_name = context.get("organization_name") or "the organization"
    sign_in_url = app_url("/login")
    if outcome == "already_member":
        subject = "You already have access to this PesaGuard workspace"
        message = (
            f"Your account already has access to {organization_name}. "
            "Sign in to continue to your workspace."
        )
        action_url = sign_in_url
        action_label = "Sign in to PesaGuard"
    elif outcome == "pending_invitation":
        subject = "Your PesaGuard workspace invitation is still pending"
        message = (
            f"An invitation to {organization_name} is already pending for this email. "
            "Use the secure acceptance link in the original invitation email. "
            "If you cannot find it, contact your organization administrator."
        )
        action_url = sign_in_url
        action_label = "Sign in to PesaGuard"
    elif outcome == "pending_request":
        token = _tracking_token(
            secret,
            context["request_id"],
            context["request_idempotency_key"],
        )
        action_url = public_url(
            "/assisted-onboarding/track",
            query={"reference": context["request_reference"]},
            fragment={"token": token},
        )
        subject = f"Your access request to {organization_name} is already under review"
        message = (
            f"An access request for {organization_name} is already awaiting review. "
            f"Reference: {context['request_reference']}. View its current status using the secure link."
        )
        action_label = "View request status securely"
    elif outcome == "email_verification_required":
        subject = "Verify your PesaGuard email before requesting workspace access"
        message = (
            "This PesaGuard account must have a verified email address before it can request "
            "or accept workspace access. Sign in and complete email verification."
        )
        action_url = app_url("/verify-email")
        action_label = "Verify your email"
    elif outcome == "resubmission_not_allowed":
        subject = f"Your access request to {organization_name} was previously declined"
        message = (
            f"A previous request to join {organization_name} was declined "
            f"(reference {context['request_reference']}). Contact the organization administrator "
            "if you believe a new request should be considered."
        )
        action_url = app_url("/login")
        action_label = "Sign in to PesaGuard"
    else:
        subject = "Action needed for your PesaGuard access request"
        message = (
            "We could not submit this access request because the account or organization "
            "needs administrator assistance. Contact PesaGuard support for help."
        )
        action_url = public_url("/contact")
        action_label = "Contact PesaGuard support"

    safe_name = html.escape(values["full_name"])
    safe_message = html.escape(message)
    safe_url = html.escape(action_url, quote=True)
    outcome_resource_id = (
        context.get("request_id")
        or context.get("invitation_id")
        or context.get("organization_id")
        or "unavailable"
    )
    outcome_key = hashlib.sha256(
        f"{outcome}:{outcome_resource_id}:{values['work_email']}".encode("utf-8")
    ).hexdigest()
    try:
        with session_factory() as session:
            _enqueue_email(
                session,
                provider,
                recipient=values["work_email"],
                subject=subject,
                text=f"Hello {values['full_name']},\n\n{message}\n\n{action_url}\n\nPesaGuard",
                markup=(
                    f"<p>Hello {safe_name},</p><p>{safe_message}</p>"
                    f'<p><a href="{safe_url}">{html.escape(action_label)}</a></p><p>PesaGuard</p>'
                ),
                purpose="membership_access_request_outcome",
                idempotency_key=f"membership-access-outcome:{outcome_key}",
                reply_to="support@pesaguard.co.ke",
            )
            session.commit()
        return True
    except (SQLAlchemyError, ValueError) as error:
        logger.error(
            "Membership access outcome email could not be queued (error_type=%s).",
            type(error).__name__,
        )
        return False


def _queue_membership_access_request_notifications(
    session_factory: Callable[[], Any],
    provider: CommunicationProvider,
    item: AssistedOnboardingRequest,
    token: str,
    values: dict[str, Any],
    organization_id: str,
) -> bool:
    track_url = public_url(
        "/assisted-onboarding/track",
        query={"reference": item.reference_number},
        fragment={"token": token},
    )
    admin_url = app_url("/team-members")
    queued = True
    try:
        with session_factory() as session:
            organization = session.query(Organization).filter_by(
                id=organization_id,
            ).one()
            tenant_id = organization.tenant_id
            owner_ids = {organization.owner_user_id} if organization.owner_user_id else set()
            owner_ids.update(
                user_id for (user_id,) in session.query(OrganizationMembership.user_id).filter_by(
                    tenant_id=tenant_id,
                    organization_id=organization_id,
                    role="owner",
                    active=True,
                ).all()
            )
            owners = session.query(UserAccount).filter(
                UserAccount.tenant_id == tenant_id,
                UserAccount.id.in_(owner_ids or {"__no_owner__"}),
                UserAccount.status == "active",
            ).all()
            for owner in owners:
                _notify(
                    session,
                    tenant_id=tenant_id,
                    user_id=owner.id,
                    organization_id=organization_id,
                    notification_type="organization_access_request",
                    title="New workspace access request",
                    message=f"{item.full_name} requested {item.requested_role} access to {organization.name}.",
                    href="/team-members",
                    idempotency_key=f"membership-access-request:{item.id}:owner:{owner.id}",
                )
                attributes = owner.attributes if isinstance(owner.attributes, dict) else {}
                if attributes.get("email_verified") is not True or not _email(owner.email):
                    continue
                _enqueue_email(
                    session,
                    provider,
                    recipient=_email(owner.email),
                    subject=f"Review a PesaGuard workspace access request · {item.reference_number}",
                    text=(
                        f"Hello {owner.username or 'Workspace administrator'},\n\n"
                        f"{item.full_name} ({item.work_email}) requested {item.requested_role} access "
                        f"to {organization.name}.\nReference: {item.reference_number}\n"
                        f"Reason: {values['description']}\n\nReview the request: {admin_url}\n\n"
                        "No workspace access has been granted. The applicant must accept an invitation "
                        "after approval.\n\nPesaGuard"
                    ),
                    markup=(
                        f"<p>Hello {html.escape(owner.username or 'Workspace administrator')},</p>"
                        f"<p><strong>{html.escape(item.full_name)}</strong> "
                        f"({html.escape(item.work_email)}) requested "
                        f"<strong>{html.escape(item.requested_role.title())}</strong> access to "
                        f"{html.escape(organization.name)}.</p>"
                        f"<p>Reference: <strong>{html.escape(item.reference_number)}</strong></p>"
                        f"<p>{html.escape(values['description'])}</p>"
                        f'<p><a href="{html.escape(admin_url, quote=True)}">Review request</a></p>'
                        "<p>No workspace access has been granted. The applicant must accept an invitation "
                        "after approval.</p><p>PesaGuard</p>"
                    ),
                    purpose="organization_membership_access_request",
                    idempotency_key=f"membership-access-request:{item.id}:owner-email:{owner.id}",
                    reply_to="support@pesaguard.co.ke",
                )
            _enqueue_email(
                session,
                provider,
                recipient=item.work_email,
                subject=f"We received your PesaGuard workspace access request · {item.reference_number}",
                text=(
                    f"Hello {item.full_name},\n\n"
                    f"We received your request to join {organization.name} as a "
                    f"{item.requested_role.title()}. The organization's administrator will review it. "
                    "Submitting a request does not grant workspace access.\n\n"
                    f"Request reference: {item.reference_number}\n"
                    f"View request status securely: {track_url}\n\n"
                    "If approved, you will receive an invitation to accept using your existing account "
                    "or create an account with this email address.\n\nPesaGuard"
                ),
                markup=(
                    f"<p>Hello {html.escape(item.full_name)},</p>"
                    f"<p>We received your request to join <strong>{html.escape(organization.name)}</strong> "
                    f"as a {html.escape(item.requested_role.title())}. The organization's administrator "
                    "will review it. Submitting a request does not grant workspace access.</p>"
                    f"<p>Request reference: <strong>{html.escape(item.reference_number)}</strong></p>"
                    f'<p><a href="{html.escape(track_url, quote=True)}">View request status securely</a></p>'
                    "<p>If approved, you will receive an invitation to accept using your existing account "
                    "or create an account with this email address.</p><p>PesaGuard</p>"
                ),
                purpose="membership_access_request_confirmation",
                idempotency_key=f"membership-access-request:{item.id}:applicant",
                reply_to="support@pesaguard.co.ke",
            )
            session.commit()
    except (SQLAlchemyError, ValueError) as error:
        queued = False
        logger.error(
            "Membership access request notifications could not be queued (request_id=%s error_type=%s).",
            item.id,
            type(error).__name__,
        )
        try:
            with session_factory() as session:
                _record_request_event(
                    session,
                    request_id=item.id,
                    event_type="notification_enqueue_failed",
                    idempotency_key="membership-access-notifications-failed",
                    details={"reason": "outbox_unavailable"},
                )
                session.commit()
        except SQLAlchemyError as audit_error:
            logger.error(
                "Membership access notification failure could not be audited (request_id=%s error_type=%s).",
                item.id,
                type(audit_error).__name__,
            )
    return queued


def queue_membership_access_status_email(session, item, *, update_id: str) -> bool:
    if item.status == "SPAM":
        return False
    try:
        token = _tracking_token(_tracking_secret(), item.id, item.idempotency_key)
        track_url = public_url(
            "/assisted-onboarding/track",
            query={"reference": item.reference_number},
            fragment={"token": token},
        )
        update = item.customer_visible_update or _status_next_action(item.status)
        status_label = item.status.replace("_", " ")
        message = (
            f"Hello {item.full_name},\n\n"
            f"The organization administrator updated your access request for "
            f"{item.organization_name}.\nStatus: {status_label}\n\n{update}\n\n"
            f"View your request securely: {track_url}\n\nPesaGuard"
        )
        markup = (
            f"<p>Hello {html.escape(item.full_name)},</p>"
            f"<p>The organization administrator updated your access request for "
            f"{html.escape(item.organization_name)}.</p>"
            f"<p><strong>Status:</strong> {html.escape(status_label)}</p>"
            f"<p>{html.escape(update)}</p>"
            f'<p><a href="{html.escape(track_url, quote=True)}">View your request securely</a></p>'
            "<p>PesaGuard</p>"
        )
        provider = build_default_provider_for_channel(CommunicationChannel.EMAIL)
        _enqueue_email(
            session,
            provider,
            recipient=item.work_email,
            subject=f"Update on your PesaGuard access request · {item.reference_number}",
            text=message,
            markup=markup,
            purpose="membership_access_request_status",
            idempotency_key=f"membership-access-status:{item.id}:{update_id}",
            reply_to="support@pesaguard.co.ke",
        )
        return True
    except (SQLAlchemyError, ValueError) as error:
        logger.error(
            "Membership access status email could not be queued (request_id=%s error_type=%s).",
            item.id,
            type(error).__name__,
        )
        raise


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

    @blueprint.post("/public/organization-applications")
    @blueprint.post("/public/assisted-requests")
    @rate_limit(max_requests_per_minute=30, endpoint_name="assisted_onboarding_request", fail_closed=True)
    def submit_assisted_request():
        unified_access = request.path.endswith("/public/organization-applications")
        certificate = None
        certificate_filename = certificate_type = certificate_digest = None
        if unified_access:
            if request.content_length is None or request.content_length > MAX_CERTIFICATE_BYTES + 65_536:
                return _error("request_too_large", "The certificate must be 10 MB or smaller.", 413)
            if request.mimetype != "multipart/form-data":
                return _error("unsupported_media_type", "Send the application and certificate together.", 415)
            raw_application = request.form.get("application", "")
            if len(raw_application.encode("utf-8")) > MAX_BODY_BYTES:
                return _error("request_too_large", "The form is too large.", 413)
            try:
                payload = json.loads(raw_application)
            except (ValueError, TypeError):
                payload = None
            certificate = request.files.get("certificate")
            certificate_filename = secure_filename(certificate.filename or "") if certificate else ""
            extension = certificate_filename.rsplit(".", 1)[-1].lower() if "." in certificate_filename else ""
            expected = CERTIFICATE_TYPES.get(extension)
            if certificate is None or not certificate_filename or expected is None:
                return _error("invalid_certificate", "Upload a PDF, JPEG, or PNG registration certificate.", 400,
                              {"certificate": "Choose a PDF, JPEG, or PNG registration certificate."})
            try:
                certificate.stream.seek(0, os.SEEK_END)
                certificate_size = certificate.stream.tell()
                certificate.stream.seek(0)
            except (OSError, ValueError, AttributeError):
                return _error("invalid_certificate", "This certificate could not be read.", 400)
            if certificate_size < 1 or certificate_size > MAX_CERTIFICATE_BYTES:
                return _error("invalid_certificate", "The certificate must be 10 MB or smaller.", 413)
            certificate_type, signature = expected
            if certificate.mimetype != certificate_type or not certificate.stream.read(len(signature)).startswith(signature):
                return _error("invalid_certificate", "The certificate content does not match its file type.", 400)
            certificate.stream.seek(0)
            digest = hashlib.sha256()
            while chunk := certificate.stream.read(64 * 1024):
                digest.update(chunk)
            certificate_digest = digest.hexdigest()
            certificate.stream.seek(0)
            try:
                scan_request_attachment(certificate.stream)
            except AttachmentMalwareDetected:
                return _error("certificate_rejected", "This certificate could not be accepted.", 422)
            except AttachmentScannerUnavailable:
                return _error("certificate_scan_unavailable", "Certificate scanning is temporarily unavailable.", 503)
            certificate.stream.seek(0)
            if isinstance(payload, dict):
                payload.update({
                    "request_type": "access_application",
                    "intake_version": "unified_v1",
                    "requested_role": "owner",
                    "preferred_contact_method": "email",
                })
        else:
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
        if not unified_access and values["request_type"] != "membership_access" and runtime_environment() in {"staging", "production"}:
            return _error("request_access_required", "Submit new organization applications at /request-access.", 410)
        if unified_access:
            values["certificate_sha256"] = certificate_digest

        if values["request_type"] == "access_application":
            with session_factory() as account_session:
                existing_state = _existing_access_account_state(
                    account_session,
                    values["work_email"],
                )
            if existing_state is not None:
                response = jsonify({
                    "existing_account": True,
                    "code": existing_state["code"],
                    "action": existing_state["action"],
                    "next": existing_state["next"],
                    "message": (
                        "You already have PesaGuard access for this account. Sign in to continue."
                        if existing_state["action"] == "sign_in"
                        else "This email has a pending PesaGuard invitation. Accept the invitation to continue."
                        if existing_state["action"] == "accept_invitation"
                        else "Verify your email address before continuing."
                        if existing_state["action"] == "resume_verification"
                        else "Your PesaGuard onboarding is incomplete. Resume onboarding to continue."
                    ),
                })
                response.headers["Cache-Control"] = "private, no-store"
                return response, 409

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
        membership_context = None
        stored_certificate_key = None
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
                if values["request_type"] == "membership_access":
                    membership_context = _resolve_membership_access_context(session, values)
                    if membership_context["outcome"] == "organization_unavailable":
                        if reservations:
                            _release_hourly_reservations(hourly_limiter, reservations)
                        return _error(
                            "organization_unavailable",
                            "We couldn't verify the organization details. Check the name and registration number.",
                            404,
                        )
                    if membership_context["outcome"] is not None:
                        continue_submission = False
                    else:
                        continue_submission = True
                else:
                    continue_submission = True
                if not continue_submission:
                    session.rollback()
                else:
                    if unified_access:
                        _lock_public_application_identity(session, values)
                    duplicate_result = _find_possible_access_duplicate(session, values, secret)
                    duplicate_match, organization_fingerprint, registration_fingerprint = duplicate_result
                    if (
                        unified_access
                        and duplicate_match is not None
                        and duplicate_match["status"] not in {"REJECTED", "CANCELLED", "CLOSED", "EXPIRED", "DUPLICATE", "SPAM"}
                        and set(duplicate_match["reasons"]) & {"email", "registration_number"}
                    ):
                        if reservations:
                            _release_hourly_reservations(hourly_limiter, reservations)
                        return _error(
                            "application_already_exists",
                            "An application for this email or registration number already exists. Use the original tracking link or contact support.",
                            409,
                        )
                    now = _now()
                    record_id = f"assisted_request_{uuid.uuid4().hex[:20]}"
                    reference = f"PG-ASSIST-{now:%Y}-{uuid.uuid4().hex[:10].upper()}"
                    token = _tracking_token(secret, record_id, idempotency_key)
                    try:
                        details = dict(values)
                        if unified_access:
                            stored_certificate_key = f"organization-applications/{record_id}/{certificate_digest}"
                            try:
                                plaintext = certificate.stream.read(MAX_CERTIFICATE_BYTES + 1)
                                if len(plaintext) != certificate_size:
                                    raise ValueError("Certificate size changed during scan")
                                sealed = encrypt_document_bytes(plaintext, object_key=stored_certificate_key)
                                R2ObjectStore().put_stream(stored_certificate_key, io.BytesIO(sealed), "application/octet-stream")
                            except (R2ConfigurationError, R2StorageError, RuntimeError, ValueError):
                                if reservations:
                                    _release_hourly_reservations(hourly_limiter, reservations)
                                return _error("certificate_storage_unavailable", "Certificate storage is temporarily unavailable.", 503)
                            details["certificate"] = {
                                "object_key": stored_certificate_key,
                                "file_name": certificate_filename,
                                "content_type": certificate_type,
                                "sha256": certificate_digest,
                                "encryption": "AES-256-GCM-v1",
                                "review_status": "pending_review",
                            }
                        encrypted_details = encrypt_value(json.dumps(details, ensure_ascii=False))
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
                        request_type=values["request_type"],
                        requested_role=values.get("requested_role", "owner"),
                        requested_organization_id=(
                            membership_context["organization"].id
                            if membership_context and values["request_type"] == "membership_access"
                            else None
                        ),
                        requester_user_id=(
                            membership_context["account"].id
                            if membership_context
                            and values["request_type"] == "membership_access"
                            and membership_context.get("account") is not None
                            else None
                        ),
                        possible_duplicate=duplicate_match is not None,
                        duplicate_reference=duplicate_match["reference"] if duplicate_match else None,
                        duplicate_match_reasons=duplicate_match["reasons"] if duplicate_match else [],
                        organization_name_fingerprint=organization_fingerprint,
                        registration_number_fingerprint=registration_fingerprint,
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
                        details={"request_type": values["request_type"]},
                    )
                    if duplicate_match:
                        _record_request_event(
                            session,
                            request_id=record_id,
                            event_type="possible_duplicate_flagged",
                            idempotency_key="possible-duplicate-flagged",
                            details={
                                "matched_reference": duplicate_match["reference"],
                                "match_reasons": duplicate_match["reasons"],
                            },
                        )
            else:
                token = _tracking_token(secret, record.id, idempotency_key)
            if record is not None:
                _queue_assisted_request_catalog_email(session, record, values)
                session.commit()
                stored_certificate_key = None
        except IntegrityError:
            session.rollback()
            existing = session.query(AssistedOnboardingRequest).filter_by(
                idempotency_key=idempotency_key,
            ).one_or_none()
            if existing is None:
                if values["request_type"] == "membership_access" and membership_context:
                    organization_id = membership_context["organization_id"]
                    with session_factory() as duplicate_session:
                        concurrent_request = duplicate_session.query(
                            AssistedOnboardingRequest,
                        ).filter(
                            AssistedOnboardingRequest.requested_organization_id == organization_id,
                            func.lower(func.trim(AssistedOnboardingRequest.work_email)) == values["work_email"],
                            AssistedOnboardingRequest.request_type == "membership_access",
                            AssistedOnboardingRequest.status.in_(_OPEN_MEMBERSHIP_REQUEST_STATUSES),
                        ).order_by(AssistedOnboardingRequest.created_at.asc()).first()
                        concurrent_context = ({
                            "outcome": "pending_request",
                            "organization_id": organization_id,
                            "organization_name": concurrent_request.organization_name,
                            "request_id": concurrent_request.id,
                            "request_reference": concurrent_request.reference_number,
                            "request_idempotency_key": concurrent_request.idempotency_key,
                        } if concurrent_request else None)
                    if concurrent_context is not None:
                        sent = _queue_membership_access_outcome_email(
                            session_factory,
                            provider,
                            values,
                            concurrent_context,
                            secret,
                        )
                        response = jsonify({
                            "status": "received",
                            "confirmation_sent": sent,
                            "message": "Check your email for secure next steps.",
                        })
                        response.headers["Cache-Control"] = "private, no-store"
                        return response, 202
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
            if stored_certificate_key:
                try:
                    R2ObjectStore().delete(stored_certificate_key)
                except (R2ConfigurationError, R2StorageError):
                    logger.error("Unattached application certificate cleanup failed.")

        if membership_context is not None and membership_context["outcome"] is not None:
            notifications_queued = _queue_membership_access_outcome_email(
                session_factory,
                provider,
                values,
                membership_context,
                secret,
            )
            response = jsonify({
                "status": "received",
                "confirmation_sent": notifications_queued,
                "message": "Check your email for secure next steps.",
            })
            response.headers["Cache-Control"] = "private, no-store"
            return response, 202

        if record is not None:
            if record.request_type == "membership_access":
                notifications_queued = _queue_membership_access_request_notifications(
                    session_factory,
                    provider,
                    record,
                    token,
                    values,
                    record.requested_organization_id,
                )
                response = jsonify({
                    "status": "received",
                    "reference": record.reference_number,
                    "tracking_token": token,
                    "notifications_queued": notifications_queued,
                })
                response.headers["Cache-Control"] = "private, no-store"
                return response, 202

            catalog_key = (
                "new_organization_submission"
                if record.request_type == "access_application"
                else "new_assisted_onboarding_request"
            )
            with session_factory() as catalog_session:
                catalog_operations_queued = catalog_session.query(
                    CommunicationNotification.id,
                ).filter_by(
                    template_id=f"email.catalog.{catalog_key}",
                    correlation_id=record.id,
                ).first() is not None
                _queue_access_request_in_app_notifications(catalog_session, record)
                catalog_session.commit()
            notifications_queued = _queue_request_emails(
                session_factory,
                provider,
                record,
                token,
                values,
                include_operations=not catalog_operations_queued,
            )
        return jsonify({
            "status": "received",
            "reference": record.reference_number,
            "tracking_token": token,
            "notifications_queued": notifications_queued,
            "message": (
                "Your organization access application has been received."
                if record.request_type == "access_application"
                else "Your assisted onboarding request has been received."
            ),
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
                    "request_expired",
                    "case_created",
                    "organization_request_approved",
                    "organization_request_rejected",
                    "organization_request_information_requested",
                    "request_fulfilled",
                }),
            ).order_by(AssistedOnboardingRequestEvent.created_at.asc()).all()
            return jsonify({
                "reference": record.reference_number,
                "organization_name": record.organization_name,
                "request_type": record.request_type,
                "status": record.status,
                "submitted_at": record.created_at.isoformat(),
                "updated_at": record.updated_at.isoformat(),
                "customer_visible_update": record.customer_visible_update,
                "next_action": _request_next_action(record),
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
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return _error("invalid_request", "Check the information and try again.", 400)
        reference = payload.get("reference")
        token = payload.get("tracking_token")
        message = _clean(payload.get("message"), limit=4000, required=True)
        try:
            update_id = uuid.UUID(request.headers.get("Idempotency-Key", "").strip()).hex
        except (ValueError, AttributeError):
            return _error("invalid_idempotency_key", "Refresh the page and try again.", 400)
        if (
            not isinstance(reference, str)
            or not re.fullmatch(r"PG-ASSIST-\d{4}-[A-F0-9]{10}", reference)
            or not isinstance(token, str)
            or not re.fullmatch(r"[a-f0-9]{64}", token)
            or not message
        ):
            return _error("invalid_request", "Check the information and try again.", 400)
        message_fingerprint = hashlib.sha256(message.encode("utf-8")).hexdigest()
        event_key = f"customer-information:{update_id}"
        idempotent_replay = False
        with session_factory() as session:
            record = session.query(AssistedOnboardingRequest).filter_by(
                reference_number=reference,
            ).with_for_update().one_or_none()
            token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
            if record is None or _is_tracking_expired(record) or not hmac.compare_digest(
                record.tracking_token_hash,
                token_hash,
            ):
                return _error("request_unavailable", "This request could not be found.", 404)
            request_id = record.id
            reference = record.reference_number
            organization_name = record.organization_name
            event = session.query(AssistedOnboardingRequestEvent).filter_by(
                request_id=request_id,
                idempotency_key=event_key,
            ).one_or_none()
            if event is not None:
                if (
                    event.event_type != "customer_information_added"
                    or event.details.get("message_fingerprint") != message_fingerprint
                ):
                    return _error("idempotency_key_conflict", "Refresh the page and try again.", 409)
                idempotent_replay = True
                status = record.status
                updated_at = event.created_at.isoformat()
            else:
                if record.status in {"CLOSED", "CANCELLED", "EXPIRED", "DUPLICATE", "SPAM"}:
                    return _error("request_closed", "This request is closed. Contact PesaGuard support for help.", 409)
                try:
                    details = json.loads(decrypt_value(record.encrypted_details))
                except (ValueError, TypeError, json.JSONDecodeError):
                    logger.exception("Assisted request details could not be decrypted (request_id=%s).", record.id)
                    return _error("request_unavailable", "This request could not be updated.", 503)
                additional = list(details.get("additional_information") or [])
                submitted_at = _now()
                additional.append({"message": message, "submitted_at": submitted_at.isoformat()})
                details["additional_information"] = additional[-10:]
                record.encrypted_details = encrypt_value(json.dumps(details, ensure_ascii=False))
                record.updated_at = submitted_at
                _record_request_event(
                    session,
                    request_id=request_id,
                    event_type="customer_information_added",
                    idempotency_key=event_key,
                    details={
                        "message_length": len(message),
                        "message_fingerprint": message_fingerprint,
                    },
                )
                try:
                    session.commit()
                except IntegrityError:
                    session.rollback()
                    event = session.query(AssistedOnboardingRequestEvent).filter_by(
                        request_id=request_id,
                        idempotency_key=event_key,
                    ).one_or_none()
                    if event is None:
                        return _error("request_unavailable", "This request could not be updated.", 503)
                    if (
                        event.event_type != "customer_information_added"
                        or event.details.get("message_fingerprint") != message_fingerprint
                    ):
                        return _error("idempotency_key_conflict", "Refresh the page and try again.", 409)
                    record = session.query(AssistedOnboardingRequest).filter_by(id=request_id).one()
                    idempotent_replay = True
                except SQLAlchemyError as error:
                    session.rollback()
                    logger.error(
                        "Assisted request information could not be saved (request_id=%s error_type=%s).",
                        request_id,
                        type(error).__name__,
                    )
                    return _error("request_unavailable", "This request could not be updated.", 503)
                status = record.status
                updated_at = record.updated_at.isoformat()

        notification_queued = _queue_customer_update_email(
            session_factory,
            provider,
            request_id=request_id,
            reference=reference,
            organization_name=organization_name,
            update_id=update_id,
        )
        return jsonify({
            "status": status,
            "updated_at": updated_at,
            "notification_queued": notification_queued,
            "idempotent_replay": idempotent_replay,
        }), 200

    @blueprint.get("/admin/assisted-requests")
    @rate_limit(max_requests_per_minute=60, endpoint_name="admin_assisted_onboarding_requests")
    @require_auth("manage:all_tenants")
    def list_assisted_requests():
        status = str(request.args.get("status") or "").strip().upper()
        if status and status not in REQUEST_STATUSES:
            return _error("invalid_status", "Choose a valid request status.", 400)
        request_type = str(request.args.get("request_type") or "").strip()
        reference = str(request.args.get("reference") or "").strip().upper()
        if request_type and request_type not in {
            "access_application",
            "assisted_onboarding",
            "legacy",
        }:
            return _error("invalid_request_type", "Choose a valid request type.", 400)
        if len(reference) > 64:
            return _error("invalid_reference", "Enter a valid request reference.", 400)
        duplicate_filter = str(request.args.get("possible_duplicate") or "").strip().lower()
        if duplicate_filter and duplicate_filter not in {"true", "false"}:
            return _error("invalid_duplicate_filter", "Choose a valid duplicate filter.", 400)
        search = str(request.args.get("search") or "").strip()
        organization = str(request.args.get("organization") or "").strip()
        organization = str(request.args.get("organization") or "").strip()
        requested_role = str(request.args.get("requested_role") or "").strip().lower()
        if len(search) > 120 or len(organization) > 200:
            return _error("invalid_search", "Use 120 characters or fewer.", 400)
        if len(organization) > 200:
            return _error("invalid_organization_filter", "Use 200 characters or fewer.", 400)
        if requested_role and requested_role not in {"owner", "analyst", "auditor"}:
            return _error("invalid_requested_role", "Choose a valid requested role.", 400)
        submitted_after = str(request.args.get("submitted_after") or "").strip()
        submitted_before = str(request.args.get("submitted_before") or "").strip()
        try:
            after_date = datetime.strptime(submitted_after, "%Y-%m-%d").replace(tzinfo=timezone.utc) if submitted_after else None
            before_date = datetime.strptime(submitted_before, "%Y-%m-%d").replace(tzinfo=timezone.utc) + timedelta(days=1) if submitted_before else None
        except ValueError:
            return _error("invalid_date_filter", "Choose valid submission dates.", 400)
        sort = str(request.args.get("sort") or "newest").strip()
        if sort not in {"newest", "oldest", "organization"}:
            return _error("invalid_sort", "Choose a valid sort order.", 400)
        try:
            limit = min(100, max(1, int(request.args.get("limit", "50"))))
            offset = max(0, int(request.args.get("offset", "0")))
        except ValueError:
            return _error("invalid_pagination", "Check the request list filters.", 400)
        if offset > 100_000:
            return _error("invalid_pagination", "Check the request list filters.", 400)
        with session_factory() as session:
            query = session.query(AssistedOnboardingRequest)
            if status:
                query = query.filter_by(status=status)
            if request_type == "legacy":
                query = query.filter(AssistedOnboardingRequest.request_type.is_(None))
            elif request_type:
                query = query.filter_by(request_type=request_type)
            if reference:
                query = query.filter_by(reference_number=reference)
            if duplicate_filter:
                query = query.filter_by(possible_duplicate=duplicate_filter == "true")
            if requested_role:
                query = query.filter_by(requested_role=requested_role)
            if organization:
                escaped_organization = organization.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                query = query.filter(
                    AssistedOnboardingRequest.organization_name.ilike(
                        f"%{escaped_organization}%",
                        escape="\\",
                    ),
                )
            if after_date:
                query = query.filter(AssistedOnboardingRequest.created_at >= after_date)
            if before_date:
                query = query.filter(AssistedOnboardingRequest.created_at < before_date)
            if search:
                escaped = search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                pattern = f"%{escaped}%"
                query = query.filter(or_(
                    AssistedOnboardingRequest.full_name.ilike(pattern, escape="\\"),
                    AssistedOnboardingRequest.work_email.ilike(pattern, escape="\\"),
                    AssistedOnboardingRequest.organization_name.ilike(pattern, escape="\\"),
                    AssistedOnboardingRequest.reference_number.ilike(pattern, escape="\\"),
                ))
            if organization:
                escaped_organization = organization.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                query = query.filter(AssistedOnboardingRequest.organization_name.ilike(
                    f"%{escaped_organization}%", escape="\\",
                ))
            total = query.count()
            ordering = (
                AssistedOnboardingRequest.organization_name.asc()
                if sort == "organization"
                else AssistedOnboardingRequest.created_at.asc()
                if sort == "oldest"
                else AssistedOnboardingRequest.created_at.desc()
            )
            rows = query.order_by(ordering, AssistedOnboardingRequest.id.asc()).offset(offset).limit(limit).all()
            reviewer_by_request = {}
            if rows:
                events = session.query(AssistedOnboardingRequestEvent).filter(
                    AssistedOnboardingRequestEvent.request_id.in_([row.id for row in rows]),
                    AssistedOnboardingRequestEvent.event_type == "reviewer_assigned",
                ).order_by(AssistedOnboardingRequestEvent.created_at.desc()).all()
                for event in events:
                    if event.request_id not in reviewer_by_request:
                        reviewer_by_request[event.request_id] = (event.details or {}).get("reviewer_email")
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
                    "phone": _request_phone_for_admin_list(item),
                    "organization_name": item.organization_name,
                    "request_type": item.request_type or "legacy",
                    "possible_duplicate": bool(item.possible_duplicate),
                    "duplicate_reference": item.duplicate_reference,
                    "duplicate_match_reasons": item.duplicate_match_reasons or [],
                    "status": item.status,
                    "expires_at": (
                        (item.updated_at + timedelta(days=ACCESS_REQUEST_EXPIRY_DAYS)).isoformat()
                        if item.status in _EXPIRABLE_REQUEST_STATUSES else None
                    ),
                    "expired_at": item.expired_at.isoformat() if item.expired_at else None,
                    "created_at": item.created_at.isoformat(),
                    "updated_at": item.updated_at.isoformat(),
                    "converted": bool(item.converted_at),
                    "requested_role": item.requested_role,
                    "assigned_reviewer": reviewer_by_request.get(item.id),
                } for item in rows],
                "total": total,
                "limit": limit,
                "offset": offset,
                "status_counts": status_counts,
                "reviewers": [{
                    "id": account.id,
                    "name": account.username,
                    "email": account.email,
                } for account in session.query(UserAccount).filter_by(status="active").all()
                    if AuthRBAC.has_role(account, "super-admin")
                    and AuthRBAC.has_permission_for_roles(AuthRBAC.normalize_roles(account.roles), "manage:all_tenants")
                    and isinstance(account.email, str) and account.email.strip()],
            }), 200

    @blueprint.get("/admin/assisted-requests/overview")
    @rate_limit(max_requests_per_minute=60, endpoint_name="admin_assisted_onboarding_overview")
    @require_auth("manage:all_tenants")
    def assisted_requests_overview():
        actionable_statuses = {
            "RECEIVED",
            "CONTACT_PENDING",
            "CONTACTED",
            "IN_PROGRESS",
            "ON_HOLD",
            "APPROVED",
            "CONVERTED_TO_CASE",
        }
        with session_factory() as session:
            status_counts = {
                row_status: count
                for row_status, count in session.query(
                    AssistedOnboardingRequest.status,
                    func.count(AssistedOnboardingRequest.id),
                ).group_by(AssistedOnboardingRequest.status).all()
            }
            recent_requests = session.query(AssistedOnboardingRequest).order_by(
                AssistedOnboardingRequest.created_at.desc(),
                AssistedOnboardingRequest.id.asc(),
            ).limit(8).all()
            recent_events = session.query(
                AssistedOnboardingRequestEvent,
                AssistedOnboardingRequest.reference_number,
            ).join(
                AssistedOnboardingRequest,
                AssistedOnboardingRequest.id == AssistedOnboardingRequestEvent.request_id,
            ).order_by(
                AssistedOnboardingRequestEvent.created_at.desc(),
                AssistedOnboardingRequestEvent.id.desc(),
            ).limit(10).all()
            latest_assignments = session.query(
                AssistedOnboardingRequestEvent.request_id,
                func.max(AssistedOnboardingRequestEvent.created_at).label("assigned_at"),
            ).filter(
                AssistedOnboardingRequestEvent.event_type == "reviewer_assigned",
            ).group_by(AssistedOnboardingRequestEvent.request_id).subquery()
            assignment_events = session.query(
                AssistedOnboardingRequestEvent.request_id,
                AssistedOnboardingRequestEvent.details,
                AssistedOnboardingRequestEvent.created_at,
                AssistedOnboardingRequestEvent.id,
            ).join(
                latest_assignments,
                (AssistedOnboardingRequestEvent.request_id == latest_assignments.c.request_id)
                & (AssistedOnboardingRequestEvent.created_at == latest_assignments.c.assigned_at),
            ).join(
                AssistedOnboardingRequest,
                AssistedOnboardingRequest.id == AssistedOnboardingRequestEvent.request_id,
            ).filter(
                AssistedOnboardingRequest.status.in_(actionable_statuses),
                AssistedOnboardingRequestEvent.event_type == "reviewer_assigned",
            ).order_by(
                AssistedOnboardingRequestEvent.created_at.desc(),
                AssistedOnboardingRequestEvent.id.desc(),
            ).all()
            reviewer_counts: dict[str, int] = {}
            assigned_request_ids: set[str] = set()
            for request_id, event_details, _created_at, _event_id in assignment_events:
                if request_id in assigned_request_ids:
                    continue
                assigned_request_ids.add(request_id)
                reviewer_id = (event_details or {}).get("reviewer_id")
                if isinstance(reviewer_id, str) and reviewer_id:
                    reviewer_counts[reviewer_id] = reviewer_counts.get(reviewer_id, 0) + 1
            reviewer_accounts = {
                account.id: account
                for account in session.query(UserAccount).filter(
                    UserAccount.id.in_(reviewer_counts.keys()),
                    UserAccount.status == "active",
                ).all()
            } if reviewer_counts else {}
            actor_ids = {
                event.actor_user_id
                for event, _reference in recent_events
                if isinstance(event.actor_user_id, str) and event.actor_user_id
            }
            actors = {
                account.id: account.username
                for account in session.query(UserAccount).filter(
                    UserAccount.id.in_(actor_ids),
                ).all()
            } if actor_ids else {}
            unassigned_count = sum(
                status_counts.get(status, 0) for status in actionable_statuses
            ) - sum(reviewer_counts.values())
            return jsonify({
                "total": sum(status_counts.values()),
                "actionable": sum(status_counts.get(status, 0) for status in actionable_statuses),
                "status_counts": status_counts,
                "recent_requests": [{
                    "id": item.id,
                    "reference": item.reference_number,
                    "full_name": item.full_name,
                    "email": item.work_email,
                    "organization_name": item.organization_name,
                    "request_type": item.request_type or "legacy",
                    "status": item.status,
                    "created_at": item.created_at.isoformat(),
                    "requested_role": item.requested_role,
                } for item in recent_requests],
                "review_workload": {
                    "unassigned": max(0, unassigned_count),
                    "reviewers": [{
                        "id": reviewer_id,
                        "name": reviewer_accounts[reviewer_id].username,
                        "email": reviewer_accounts[reviewer_id].email,
                        "open_requests": count,
                    } for reviewer_id, count in sorted(reviewer_counts.items())
                        if reviewer_id in reviewer_accounts],
                },
                "recent_activity": [{
                    "id": event.id,
                    "reference": reference,
                    "event_type": event.event_type,
                    "actor_user_id": event.actor_user_id,
                    "actor_name": actors.get(event.actor_user_id, "System"),
                    "created_at": event.created_at.isoformat(),
                } for event, reference in recent_events],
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
            if not isinstance(details, dict):
                return _error("request_data_unavailable", "Request details are temporarily unavailable.", 503)
            public_details = dict(details)
            certificate_info = public_details.get("certificate")
            if isinstance(certificate_info, dict):
                public_details["certificate"] = {
                    "file_name": certificate_info.get("file_name"),
                    "content_type": certificate_info.get("content_type"),
                    "sha256": certificate_info.get("sha256"),
                    "encryption": certificate_info.get("encryption"),
                    "review_status": certificate_info.get("review_status"),
                    "download_url": f"/auth/onboarding/admin/assisted-requests/{item.id}/certificate",
                }
            events = session.query(AssistedOnboardingRequestEvent).filter_by(
                request_id=item.id,
            ).order_by(AssistedOnboardingRequestEvent.created_at.asc()).all()
            actor_ids = {
                event.actor_user_id
                for event in events
                if isinstance(event.actor_user_id, str) and event.actor_user_id
            }
            event_actors = {
                account.id: account.username
                for account in session.query(UserAccount).filter(UserAccount.id.in_(actor_ids)).all()
            } if actor_ids else {}
            notification_warnings = []
            retried_warning_ids = {
                event.details.get("warning_id")
                for event in events
                if event.event_type == "notification_retry_queued"
                and isinstance(event.details, dict)
                and isinstance(event.details.get("warning_id"), str)
            }
            for event in events:
                if event.id in retried_warning_ids:
                    continue
                event_details = event.details if isinstance(event.details, dict) else {}
                if event.event_type == "notification_enqueue_failed":
                    purpose = event_details.get("purpose")
                    reason = event_details.get("reason")
                    notification_warnings.append({
                        "id": event.id,
                        "purpose": purpose if purpose in {
                            "assisted_onboarding_operations_request",
                            "assisted_onboarding_request_acknowledgement",
                            "assisted_onboarding_customer_update",
                        } else "unknown",
                        "reason": reason if reason in {
                            "recipient_not_configured",
                            "outbox_unavailable",
                        } else "queue_failed",
                        "retryable": isinstance(
                            event_details.get("retry_payload_encrypted"),
                            str,
                        ),
                        "created_at": event.created_at.isoformat(),
                    })
                elif (
                    event.event_type == "request_updated"
                    and event_details.get("notification_queued") is False
                    and (
                        event.from_status != event.to_status
                        or event_details.get("customer_update_changed") is True
                    )
                ):
                    notification_warnings.append({
                        "id": event.id,
                        "purpose": "assisted_onboarding_customer_status_update",
                        "reason": "queue_failed",
                        "retryable": (
                            isinstance(event_details.get("retry_payload_encrypted"), str)
                            and event_details.get("status_notification_fingerprint")
                            == _status_notification_fingerprint(
                                item.status,
                                item.customer_visible_update,
                            )
                        ),
                        "created_at": event.created_at.isoformat(),
                    })
            case = session.query(AssistedOnboardingCase).filter_by(
                source_request_id=item.id,
            ).one_or_none()
            organization_payload = None
            if case is not None and case.organization_id:
                organization = session.query(Organization).filter_by(
                    id=case.organization_id,
                    tenant_id=case.tenant_id,
                ).one_or_none()
                memberships = session.query(OrganizationMembership, UserAccount).join(
                    UserAccount,
                    (UserAccount.id == OrganizationMembership.user_id)
                    & (UserAccount.tenant_id == OrganizationMembership.tenant_id),
                ).filter(
                    OrganizationMembership.organization_id == case.organization_id,
                    OrganizationMembership.tenant_id == case.tenant_id,
                    OrganizationMembership.active.is_(True),
                ).order_by(OrganizationMembership.created_at.asc()).all()
                organization_payload = None if organization is None else {
                    "id": organization.id,
                    "name": organization.name,
                    "status": organization.status,
                    "tenant_id": organization.tenant_id,
                    "administrators": [{
                        "user_id": account.id,
                        "name": account.username,
                        "email": account.email,
                        "role": membership.role,
                    } for membership, account in memberships],
                }
            invitation_status = None
            invitation_payload = None
            if case is not None and case.invitation_id:
                invitation = session.query(OrganizationInvitation).filter_by(
                    id=case.invitation_id,
                    tenant_id=case.tenant_id,
                ).one_or_none()
                invitation_status = invitation.status if invitation is not None else None
                if invitation is not None:
                    invitation_payload = {
                        "id": invitation.id,
                        "email": invitation.email,
                        "role": invitation.role,
                        "status": invitation.status,
                        "provider_status": invitation.provider_status,
                        "created_at": invitation.created_at.isoformat(),
                        "expires_at": invitation.expires_at.isoformat(),
                        "accepted_at": invitation.accepted_at.isoformat() if invitation.accepted_at else None,
                        "revoked_at": invitation.revoked_at.isoformat() if invitation.revoked_at else None,
                    }
            notifications = (
                session.query(CommunicationNotification, CommunicationOutboxEntry)
                .outerjoin(
                    CommunicationOutboxEntry,
                    CommunicationOutboxEntry.notification_id == CommunicationNotification.id,
                )
                .filter(or_(
                    (
                        (CommunicationNotification.tenant_id == "pesaguard-assisted-onboarding")
                        & CommunicationNotification.idempotency_key.like(
                            f"assisted-request:{item.id}:%"
                        )
                    ),
                    (
                        (CommunicationNotification.tenant_id == "public")
                        & (CommunicationNotification.correlation_id == item.id)
                        & CommunicationNotification.template_id.in_((
                            "email.catalog.assisted_onboarding_confirmation",
                            "email.catalog.organization_application_submitted",
                        ))
                    ),
                ))
                .order_by(CommunicationNotification.created_at.asc())
                .all()
            )
            return jsonify({
                "request": {
                    "id": item.id,
                    "reference": item.reference_number,
                    "full_name": item.full_name,
                    "email": item.work_email,
                    "organization_name": item.organization_name,
                    "request_type": item.request_type or "legacy",
                    "requested_role": item.requested_role,
                    "assigned_reviewer": next((
                        (event.details or {}).get("reviewer_email") for event in reversed(events)
                        if event.event_type == "reviewer_assigned"
                    ), None),
                    "possible_duplicate": bool(item.possible_duplicate),
                    "duplicate_reference": item.duplicate_reference,
                    "duplicate_match_reasons": item.duplicate_match_reasons or [],
                    "status": item.status,
                    "expires_at": (
                        (item.updated_at + timedelta(days=ACCESS_REQUEST_EXPIRY_DAYS)).isoformat()
                        if item.status in _EXPIRABLE_REQUEST_STATUSES else None
                    ),
                    "expired_at": item.expired_at.isoformat() if item.expired_at else None,
                    "allowed_transitions": sorted(REQUEST_TRANSITIONS.get(item.status, set())),
                    "customer_visible_update": item.customer_visible_update,
                    "details": public_details,
                    "created_at": item.created_at.isoformat(),
                    "updated_at": item.updated_at.isoformat(),
                    "converted": bool(item.converted_at),
                    "organization": organization_payload,
                    "notification_warnings": notification_warnings,
                    "case": None if case is None else {
                        "id": case.id,
                        "organization_id": case.organization_id,
                        "status": case.status,
                        "invitation_status": invitation_status,
                        **({"invitation": invitation_payload} if invitation_payload is not None else {}),
                    },
                    "notifications": [{
                        "id": notification.id,
                        "purpose": (
                            (notification.metadata_json or {}).get("catalog_key")
                            or (notification.metadata_json or {}).get("purpose")
                            or "unknown"
                        ),
                        "status": notification.status,
                        "outbox_status": outbox.status if outbox is not None else None,
                        "attempt_count": outbox.attempt_count if outbox is not None else 0,
                        "max_attempts": outbox.max_attempts if outbox is not None else 0,
                        "failure_code": notification.failure_code,
                        "retryable": outbox is not None and outbox.status == "dead_letter",
                    } for notification, outbox in notifications],
                },
                "events": [{
                    "id": event.id,
                    "event_type": event.event_type,
                    "from_status": event.from_status,
                    "to_status": event.to_status,
                    "actor_user_id": event.actor_user_id,
                    "actor_name": event_actors.get(event.actor_user_id, "System"),
                    "created_at": event.created_at.isoformat(),
                    "details": event.details if isinstance(event.details, dict) else {},
                } for event in events],
            }), 200

    @blueprint.post("/admin/assisted-requests/<request_id>/reviewer")
    @rate_limit(max_requests_per_minute=30, endpoint_name="admin_assisted_request_reviewer")
    @require_auth("manage:all_tenants")
    def assign_assisted_request_reviewer(request_id: str):
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or set(payload) != {"reviewer_id"}:
            return _error("invalid_reviewer_assignment", "Choose an active Super Admin reviewer.", 400)
        reviewer_id = payload.get("reviewer_id")
        if not isinstance(reviewer_id, str) or not reviewer_id.strip() or len(reviewer_id) > 128:
            return _error("invalid_reviewer_assignment", "Choose an active Super Admin reviewer.", 400)
        try:
            idempotency_key = str(uuid.UUID(request.headers.get("Idempotency-Key", "").strip()))
        except (ValueError, AttributeError):
            return _error("invalid_idempotency_key", "Refresh the page and try again.", 400)
        actor = _principal()
        with session_factory() as session:
            item = session.query(AssistedOnboardingRequest).filter_by(id=request_id).with_for_update().one_or_none()
            if item is None:
                return _error("request_not_found", "This request could not be found.", 404)
            reviewer = session.query(UserAccount).filter_by(id=reviewer_id.strip(), status="active").one_or_none()
            if reviewer is None or not AuthRBAC.has_role(reviewer, "super-admin") or not AuthRBAC.has_permission_for_roles(AuthRBAC.normalize_roles(reviewer.roles), "manage:all_tenants"):
                return _error("reviewer_not_authorized", "Choose an active Super Admin reviewer.", 400)
            event_key = f"reviewer-assignment:{idempotency_key}"
            replay = session.query(AssistedOnboardingRequestEvent).filter_by(request_id=item.id, idempotency_key=event_key).one_or_none()
            if replay is None:
                _record_request_event(
                    session, request_id=item.id, event_type="reviewer_assigned",
                    idempotency_key=event_key, actor_user_id=_user_id(actor),
                    from_status=item.status, to_status=item.status,
                    details={"reviewer_id": reviewer.id, "reviewer_email": reviewer.email, "reviewer_name": reviewer.username},
                )
                session.commit()
            return jsonify({"request_id": item.id, "reviewer_id": reviewer.id, "reviewer_email": reviewer.email, "idempotent_replay": replay is not None}), 200

    @blueprint.post("/admin/assisted-requests/<request_id>/notes")
    @rate_limit(max_requests_per_minute=30, endpoint_name="admin_assisted_request_internal_note")
    @require_auth("manage:all_tenants")
    def add_assisted_request_internal_note(request_id: str):
        payload = request.get_json(silent=True)
        note = payload.get("note") if isinstance(payload, dict) and set(payload) == {"note"} else None
        if not isinstance(note, str) or not note.strip() or len(note.strip()) > 4000:
            return _error("invalid_internal_note", "Enter an internal note of 1 to 4,000 characters.", 400)
        try:
            idempotency_key = str(uuid.UUID(request.headers.get("Idempotency-Key", "").strip()))
        except (ValueError, AttributeError):
            return _error("invalid_idempotency_key", "Refresh the page and try again.", 400)
        actor = _principal()
        with session_factory() as session:
            item = session.query(AssistedOnboardingRequest).filter_by(id=request_id).with_for_update().one_or_none()
            if item is None:
                return _error("request_not_found", "This request could not be found.", 404)
            event_key = f"internal-note:{idempotency_key}"
            replay = session.query(AssistedOnboardingRequestEvent).filter_by(request_id=item.id, idempotency_key=event_key).one_or_none()
            if replay is None:
                _record_request_event(
                    session, request_id=item.id, event_type="internal_note_added",
                    idempotency_key=event_key, actor_user_id=_user_id(actor),
                    from_status=item.status, to_status=item.status,
                    details={"note": note.strip()},
                )
                session.commit()
            return jsonify({"request_id": item.id, "event_id": replay.id if replay else None, "idempotent_replay": replay is not None}), 201

    @blueprint.post("/admin/assisted-requests/<request_id>/reopen")
    @rate_limit(max_requests_per_minute=30, endpoint_name="admin_assisted_request_reopen")
    @require_auth("manage:all_tenants")
    def reopen_assisted_request(request_id: str):
        payload = request.get_json(silent=True)
        reason = payload.get("reason") if isinstance(payload, dict) and set(payload) == {"reason"} else None
        if not isinstance(reason, str) or not reason.strip() or len(reason.strip()) > 1000:
            return _error("reopen_reason_required", "Enter a reason of 1 to 1,000 characters.", 400)
        try:
            idempotency_key = str(uuid.UUID(request.headers.get("Idempotency-Key", "").strip()))
        except (ValueError, AttributeError):
            return _error("invalid_idempotency_key", "Refresh the page and try again.", 400)
        actor = _principal()
        with session_factory() as session:
            item = session.query(AssistedOnboardingRequest).filter_by(id=request_id).with_for_update().one_or_none()
            if item is None:
                return _error("request_not_found", "This request could not be found.", 404)
            event_key = f"request-reopened:{idempotency_key}"
            replay = session.query(AssistedOnboardingRequestEvent).filter_by(request_id=item.id, idempotency_key=event_key).one_or_none()
            if replay is not None:
                return jsonify({"request_id": item.id, "status": item.status, "idempotent_replay": True}), 200
            if item.status not in {"CLOSED", "CANCELLED", "EXPIRED", "REJECTED"}:
                return _error("request_not_reopenable", "This request status cannot be reopened.", 409)
            before = item.status
            item.status = "IN_PROGRESS"
            item.expired_at = None
            item.customer_visible_update = reason.strip()
            item.updated_at = _now()
            notification_queued = False
            try:
                with session.begin_nested():
                    notification_queued = _enqueue_customer_status_email(
                        session, provider, item, update_id=idempotency_key,
                        message=_customer_status_email_payload(item, update_id=idempotency_key),
                    )
            except (SQLAlchemyError, ValueError) as error:
                logger.error("Assisted request reopen notification could not be queued (request_id=%s error_type=%s).", item.id, type(error).__name__)
            _record_request_event(
                session, request_id=item.id, event_type="request_reopened",
                idempotency_key=event_key, actor_user_id=_user_id(actor),
                from_status=before, to_status=item.status,
                details={"reason": reason.strip(), "notification_queued": notification_queued},
            )
            session.commit()
            return jsonify({"request_id": item.id, "status": item.status, "notification_queued": notification_queued, "idempotent_replay": False}), 200

    @blueprint.post("/admin/assisted-requests/<request_id>/notifications/<notification_id>/retry")
    @require_auth("manage:all_tenants")
    def retry_assisted_request_notification(request_id: str, notification_id: str):
        actor = _principal()
        with session_factory() as session:
            item = session.query(AssistedOnboardingRequest).filter_by(
                id=request_id,
            ).with_for_update().one_or_none()
            if item is None:
                return _error("request_not_found", "This request could not be found.", 404)
            notification = session.query(CommunicationNotification).filter(
                CommunicationNotification.id == notification_id,
                or_(
                    (
                        (CommunicationNotification.tenant_id == "pesaguard-assisted-onboarding")
                        & CommunicationNotification.idempotency_key.startswith(
                            f"assisted-request:{item.id}:"
                        )
                    ),
                    (
                        (CommunicationNotification.tenant_id == "public")
                        & (CommunicationNotification.correlation_id == item.id)
                        & CommunicationNotification.template_id.in_((
                            "email.catalog.assisted_onboarding_confirmation",
                            "email.catalog.organization_application_submitted",
                        ))
                    ),
                ),
            ).one_or_none()
            if notification is None:
                return _error("notification_not_found", "This notification could not be found.", 404)
            outbox = session.query(CommunicationOutboxEntry).filter_by(
                notification_id=notification.id,
                tenant_id=notification.tenant_id,
            ).with_for_update().one_or_none()
            if outbox is None or outbox.status != "dead_letter":
                return _error("notification_not_retryable", "This notification is not ready to retry.", 409)
            try:
                replay_dead_letter(session, outbox.id)
                _record_request_event(
                    session,
                    request_id=item.id,
                    event_type="notification_retry_queued",
                    idempotency_key=f"notification-retry:{notification.id}:{uuid.uuid4()}",
                    actor_user_id=_user_id(actor),
                    details={"notification_id": notification.id},
                )
                session.commit()
            except SQLAlchemyError as error:
                session.rollback()
                logger.error(
                    "Assisted request notification retry failed (request_id=%s error_type=%s).",
                    item.id,
                    type(error).__name__,
                )
                return _error(
                    "notification_retry_unavailable",
                    "This notification could not be retried.",
                    503,
                )
            return jsonify({"status": "queued"}), 202

    @blueprint.post(
        "/admin/assisted-requests/<request_id>/notification-warnings/<warning_id>/retry"
    )
    @require_auth("manage:all_tenants")
    def retry_assisted_request_notification_warning(request_id: str, warning_id: str):
        actor = _principal()
        with session_factory() as session:
            item = session.query(AssistedOnboardingRequest).filter_by(
                id=request_id,
            ).with_for_update().one_or_none()
            if item is None:
                return _error("request_not_found", "This request could not be found.", 404)
            warning = session.query(AssistedOnboardingRequestEvent).filter_by(
                id=warning_id,
                request_id=item.id,
            ).one_or_none()
            if warning is None:
                return _error("notification_warning_not_found", "This notification warning could not be found.", 404)
            retry_event_key = f"notification-warning-retry:{warning.id}"
            completed_retry = session.query(AssistedOnboardingRequestEvent).filter_by(
                request_id=item.id,
                idempotency_key=retry_event_key,
            ).one_or_none()
            if completed_retry is not None:
                return jsonify({"status": "queued", "idempotent_replay": True}), 200

            warning_details = warning.details if isinstance(warning.details, dict) else {}
            if (
                warning.event_type == "request_updated"
                and warning_details.get("notification_queued") is False
            ):
                if warning_details.get("status_notification_fingerprint") != (
                    _status_notification_fingerprint(
                        item.status,
                        item.customer_visible_update,
                    )
                ):
                    return _error(
                        "notification_warning_stale",
                        "This failed notification no longer matches the current request update.",
                        409,
                    )
            elif warning.event_type != "notification_enqueue_failed":
                return _error(
                    "notification_warning_not_retryable",
                    "This notification warning cannot be retried.",
                    409,
                )

            encrypted_payload = warning_details.get("retry_payload_encrypted")
            if not isinstance(encrypted_payload, str):
                return _error(
                    "notification_warning_not_retryable",
                    "This notification warning cannot be retried.",
                    409,
                )
            purpose = warning_details.get("purpose")
            if purpose not in {
                None,
                "assisted_onboarding_operations_request",
                "assisted_onboarding_request_acknowledgement",
                "assisted_onboarding_customer_update",
            }:
                return _error(
                    "notification_warning_not_retryable",
                    "This notification warning cannot be retried.",
                    409,
                )
            try:
                messages = json.loads(decrypt_value(encrypted_payload))
            except (ValueError, TypeError, json.JSONDecodeError) as error:
                logger.error(
                    "Assisted notification retry payload unavailable (request_id=%s error_type=%s).",
                    item.id,
                    type(error).__name__,
                )
                return _error(
                    "notification_retry_unavailable",
                    "The notification could not be queued. Correct the issue and retry.",
                    503,
                )
            expected_prefix = f"assisted-request:{item.id}:"
            if not isinstance(messages, list) or not messages:
                return _error(
                    "notification_warning_not_retryable",
                    "This notification warning cannot be retried.",
                    409,
                )
            expected_keys: set[str]
            if warning.event_type == "request_updated":
                update_match = re.fullmatch(
                    r"request-update:([0-9a-fA-F-]{36})",
                    warning.idempotency_key,
                )
                if update_match is None:
                    return _error(
                        "notification_warning_not_retryable",
                        "This notification warning cannot be retried.",
                        409,
                    )
                expected_keys = {
                    f"{expected_prefix}review:{uuid.UUID(update_match.group(1))}",
                }
            elif purpose == "assisted_onboarding_customer_update":
                update_match = re.fullmatch(
                    rf"{re.escape(expected_prefix)}customer-update:([0-9a-f]{{32}}):(recipient-missing|failed)",
                    warning.idempotency_key,
                )
                if update_match is None:
                    return _error(
                        "notification_warning_not_retryable",
                        "This notification warning cannot be retried.",
                        409,
                    )
                expected_keys = {
                    f"{expected_prefix}customer-update:{update_match.group(1)}",
                }
            elif warning.idempotency_key == f"{expected_prefix}notifications-failed":
                expected_keys = {
                    f"{expected_prefix}operations",
                    f"{expected_prefix}requester",
                }
            elif warning.idempotency_key.endswith(":recipient-missing"):
                expected_keys = {
                    warning.idempotency_key.removesuffix(":recipient-missing"),
                }
            else:
                return _error(
                    "notification_warning_not_retryable",
                    "This notification warning cannot be retried.",
                    409,
                )
            for message in messages:
                if (
                    not isinstance(message, dict)
                    or any(not isinstance(message.get(field), str) for field in (
                        "subject",
                        "text",
                        "markup",
                        "purpose",
                        "idempotency_key",
                        "reply_to",
                    ))
                    or not message["idempotency_key"].startswith(expected_prefix)
                    or message["idempotency_key"] not in expected_keys
                    or message["purpose"] not in {
                        "assisted_onboarding_operations_request",
                        "assisted_onboarding_request_acknowledgement",
                        "assisted_onboarding_customer_update",
                        "assisted_onboarding_request_status_update",
                    }
                    or (
                        message.get("recipient") is not None
                        and not isinstance(message.get("recipient"), str)
                    )
                    or message.get("recipient_source") not in {None, "assisted_operations"}
                    or (
                        not message.get("recipient")
                        and message.get("recipient_source") != "assisted_operations"
                    )
                ):
                    return _error(
                        "notification_warning_not_retryable",
                        "This notification warning cannot be retried.",
                        409,
                    )
                if (
                    warning.event_type == "request_updated"
                    and message["purpose"] != "assisted_onboarding_request_status_update"
                ):
                    return _error(
                        "notification_warning_not_retryable",
                        "This notification warning cannot be retried.",
                        409,
                    )

        try:
            for message in messages:
                recipient = message["recipient"]
                if not recipient:
                    recipient = (
                        os.getenv("ASSISTED_ONBOARDING_NOTIFICATION_EMAIL", "").strip()
                        or configured_contact_recipient("sales")
                    )
                if not recipient:
                    return _error(
                        "notification_retry_unavailable",
                        "The notification recipient is not configured. Correct the issue and retry.",
                        503,
                    )
                message["recipient"] = recipient
            with session_factory() as session:
                try:
                    with session.begin():
                        for message in messages:
                            _enqueue_email(
                                session,
                                provider,
                                recipient=message["recipient"],
                                subject=message["subject"],
                                text=message["text"],
                                markup=message["markup"],
                                purpose=message["purpose"],
                                idempotency_key=message["idempotency_key"],
                                reply_to=message["reply_to"],
                            )
                        _record_request_event(
                            session,
                            request_id=request_id,
                            event_type="notification_retry_queued",
                            idempotency_key=retry_event_key,
                            actor_user_id=_user_id(actor),
                            details={"warning_id": warning_id},
                        )
                except (SQLAlchemyError, ValueError) as error:
                    logger.error(
                        "Assisted request notification retry failed (request_id=%s error_type=%s).",
                        request_id,
                        type(error).__name__,
                    )
                    return _error(
                        "notification_retry_unavailable",
                        "The notification could not be queued. Correct the issue and retry.",
                        503,
                    )
        except SQLAlchemyError as error:
            logger.error(
                "Assisted request notification retry failed (request_id=%s error_type=%s).",
                request_id,
                type(error).__name__,
            )
            return _error(
                "notification_retry_unavailable",
                "The notification could not be queued. Correct the issue and retry.",
                503,
            )
        return jsonify({"status": "queued", "idempotent_replay": False}), 202

    @blueprint.get("/admin/assisted-requests/<request_id>/certificate")
    @require_auth("manage:all_tenants")
    def download_organization_certificate(request_id: str):
        with session_factory() as session:
            item = session.query(AssistedOnboardingRequest).filter_by(
                id=request_id, request_type="access_application",
            ).one_or_none()
            if item is None:
                return _error("request_not_found", "This request could not be found.", 404)
            try:
                details = json.loads(decrypt_value(item.encrypted_details))
            except (ValueError, TypeError, json.JSONDecodeError):
                return _error("certificate_unavailable", "The certificate is temporarily unavailable.", 503)
            certificate_info = details.get("certificate") if isinstance(details, dict) else None
            if not isinstance(certificate_info, dict) or not certificate_info.get("object_key"):
                return _error("certificate_not_found", "This request has no certificate.", 404)
            try:
                stream = R2ObjectStore().open_stream(certificate_info["object_key"])
                try:
                    sealed = stream.read(MAX_CERTIFICATE_BYTES + 36)
                finally:
                    stream.close()
                if len(sealed) > MAX_CERTIFICATE_BYTES + 35:
                    raise ValueError("Encrypted certificate exceeds limit")
                plaintext = decrypt_document_bytes(sealed, object_key=certificate_info["object_key"])
                if not hmac.compare_digest(hashlib.sha256(plaintext).hexdigest(), certificate_info["sha256"]):
                    raise ValueError("Certificate integrity mismatch")
                response = send_file(
                    io.BytesIO(plaintext),
                    mimetype=certificate_info["content_type"],
                    as_attachment=True,
                    download_name=secure_filename(certificate_info["file_name"]) or "registration-certificate",
                    max_age=0,
                )
                response.headers["Cache-Control"] = "private, no-store"
                response.headers["X-Content-Type-Options"] = "nosniff"
                response.headers["Content-Security-Policy"] = "sandbox"
                response.headers["X-Download-Options"] = "noopen"
                response.headers["Referrer-Policy"] = "no-referrer"
                return response
            except (R2ConfigurationError, R2StorageError, RuntimeError, ValueError):
                return _error("certificate_unavailable", "The certificate is temporarily unavailable.", 503)

    @blueprint.post("/admin/assisted-requests/<request_id>/certificate/review")
    @require_auth("manage:all_tenants")
    def review_organization_certificate(request_id: str):
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or set(payload) - {"decision", "reason"}:
            return _error("invalid_review", "Check the document review and try again.", 400)
        decision = payload.get("decision")
        reason = payload.get("reason")
        if decision not in {"verified", "rejected"} or (
            decision == "rejected" and (not isinstance(reason, str) or not reason.strip() or len(reason.strip()) > 1000)
        ):
            return _error("invalid_review", "Record a valid decision and rejection reason.", 400)
        raw_key = request.headers.get("Idempotency-Key", "")
        try:
            event_key = f"certificate-review:{uuid.UUID(raw_key)}"
        except (ValueError, AttributeError):
            return _error("invalid_idempotency_key", "Refresh the page and try again.", 400)
        with session_factory() as session:
            item = session.query(AssistedOnboardingRequest).filter_by(
                id=request_id, request_type="access_application",
            ).with_for_update().one_or_none()
            if item is None:
                return _error("request_not_found", "This request could not be found.", 404)
            prior = session.query(AssistedOnboardingRequestEvent.id).filter_by(
                request_id=item.id, idempotency_key=event_key,
            ).first()
            if prior:
                return jsonify({"status": "recorded", "idempotent_replay": True}), 200
            if item.status in {"APPROVED", "CONVERTED_TO_CASE", "FULFILLED", "REJECTED", "CLOSED", "CANCELLED"}:
                return _error("review_closed", "This request can no longer be reviewed.", 409)
            try:
                details = json.loads(decrypt_value(item.encrypted_details))
            except (ValueError, TypeError, json.JSONDecodeError):
                return _error("request_data_invalid", "The certificate could not be reviewed.", 409)
            certificate_info = details.get("certificate") if isinstance(details, dict) else None
            if not isinstance(certificate_info, dict) or not certificate_info.get("object_key"):
                return _error("certificate_not_found", "This request has no certificate.", 404)
            previous = certificate_info.get("review_status")
            certificate_info["review_status"] = decision
            details["certificate"] = certificate_info
            item.encrypted_details = encrypt_value(json.dumps(details, ensure_ascii=False))
            item.updated_at = _now()
            _record_request_event(
                session, request_id=item.id,
                event_type="certificate_reviewed", idempotency_key=event_key,
                actor_user_id=_user_id(_principal()),
                details={"from_status": previous, "to_status": decision,
                         **({"reason": reason.strip()} if decision == "rejected" else {})},
            )
            try:
                session.commit()
            except SQLAlchemyError:
                session.rollback()
                return _error("review_unavailable", "The document review could not be saved.", 503)
            return jsonify({"status": decision, "idempotent_replay": False}), 200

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
        duplicate_review_reason = payload.get("duplicate_review_reason")
        if set(payload) - {"status", "customer_visible_update", "duplicate_review_reason"}:
            return _error("invalid_request_update", "Check the request update and try again.", 400)
        if duplicate_review_reason is not None and (
            not isinstance(duplicate_review_reason, str)
            or not duplicate_review_reason.strip()
            or len(duplicate_review_reason.strip()) > 1000
        ):
            return _error("invalid_duplicate_review", "Add a concise duplicate-review rationale.", 400)
        if requested_status is not None and (
            not isinstance(requested_status, str) or requested_status.upper() not in REQUEST_STATUSES
        ):
            return _error("invalid_status", "Choose a valid request status.", 400)
        if update is not None and (not isinstance(update, str) or len(update.strip()) > 1000):
            return _error("invalid_customer_update", "Use 1,000 characters or fewer.", 400)
        if (
            isinstance(requested_status, str)
            and requested_status.upper() in {"APPROVED", "REJECTED", "ON_HOLD", "CLOSED", "CANCELLED"}
            and (not isinstance(update, str) or not update.strip())
        ):
            return _error(
                "decision_update_required",
                "Add a customer-visible explanation for this decision or cancellation.",
                400,
                {"customer_visible_update": "Add the update that will be shared with the applicant."},
            )
        actor = _principal()
        prepared_access = None
        with session_factory() as session:
            item = session.query(AssistedOnboardingRequest).filter_by(
                id=request_id,
            ).with_for_update().one_or_none()
            if item is None:
                return _error("request_not_found", "This request could not be found.", 404)
            if isinstance(requested_status, str) and requested_status.upper() == "APPROVED" and item.request_type == "access_application":
                try:
                    details = json.loads(decrypt_value(item.encrypted_details))
                except (ValueError, TypeError, json.JSONDecodeError):
                    return _error("request_data_invalid", "The application could not be reviewed.", 409)
                if not isinstance(details, dict):
                    return _error("request_data_invalid", "The application could not be reviewed.", 409)
                if details.get("intake_version") == "unified_v1" and (
                    not isinstance(details.get("certificate"), dict)
                    or details["certificate"].get("review_status") != "verified"
                ):
                    return _error("certificate_verification_required", "Verify the registration certificate before approval.", 409)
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
            if (isinstance(requested_status, str) and requested_status.upper() == "APPROVED"
                    and before != "APPROVED" and item.request_type == "access_application"
                    and details.get("intake_version") == "unified_v1"):
                if item.possible_duplicate and not duplicate_review_reason:
                    return _error("duplicate_review_required", "Record the duplicate review before approving.", 409)
                try:
                    prepared_access = _prepare_approved_organization_access(
                        session, item, details,
                        actor_id=_user_id(actor),
                        duplicate_review_reason=duplicate_review_reason.strip() if duplicate_review_reason else None,
                    )
                except DeliveryCapabilityError:
                    session.rollback()
                    return _error("invitation_unavailable", "Account invitation is temporarily unavailable.", 503)
                except (ValueError, IntegrityError):
                    session.rollback()
                    return _error("organization_match_requires_review", "A matching organization exists. Review it before approving.", 409)
                except SQLAlchemyError:
                    session.rollback()
                    return _error("request_update_unavailable", "This request could not be updated.", 503)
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
            status_email_payload = None
            if changed and item.status != "SPAM":
                status_email_payload = _customer_status_email_payload(
                    item,
                    update_id=idempotency_key,
                )
                try:
                    with session.begin_nested():
                        notification_queued = _enqueue_customer_status_email(
                            session,
                            provider,
                            item,
                            update_id=idempotency_key,
                            message=status_email_payload,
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
                    **({
                        "retry_payload_encrypted": _encrypted_notification_retry_payload([
                            status_email_payload,
                        ]),
                        "status_notification_fingerprint": _status_notification_fingerprint(
                            item.status,
                            item.customer_visible_update,
                        ),
                    } if not notification_queued and status_email_payload else {}),
                    "decision_reason": (
                        item.customer_visible_update
                        if before != item.status and item.status in {"APPROVED", "REJECTED", "ON_HOLD", "CLOSED", "CANCELLED"}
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
            invitation_email_accepted = None
            if prepared_access is not None:
                organization, invitation, token = prepared_access
                try:
                    delivery = _invitation_email(
                        invitation_id=invitation.id,
                        email=invitation.email,
                        role=invitation.role,
                        token=token,
                        organization_id=organization.id,
                        organization_name=organization.name,
                        inviter=_user_id(actor),
                    )
                    invitation_email_accepted = bool(delivery.ok)
                except Exception as error:
                    logger.error("Approved access invitation could not be sent (error_type=%s).", type(error).__name__)
                    invitation_email_accepted = False
                with session_factory() as delivery_session:
                    stored_invitation = delivery_session.query(OrganizationInvitation).filter_by(id=invitation.id).with_for_update().one_or_none()
                    if stored_invitation is not None:
                        stored_invitation.provider_status = "accepted" if invitation_email_accepted else "failed"
                        delivery_session.commit()
            return jsonify({
                "reference": item.reference_number,
                "status": item.status,
                "notification_queued": notification_queued,
                "idempotent_replay": False,
                **({"invitation_email_accepted": invitation_email_accepted,
                    "delivery_confirmed": False} if prepared_access is not None else {}),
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
            organizations = session.query(Organization).filter(
                Organization.tenant_id == tenant_id,
                Organization.status == "draft",
                Organization.owner_user_id.is_(None),
                or_(*identity_filters),
                ~Organization.id.in_(applications),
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
        if not isinstance(payload, dict) or set(payload) - {
            "existing_organization_id",
            "duplicate_review_reason",
        }:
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
        duplicate_review_reason = payload.get("duplicate_review_reason")
        if duplicate_review_reason is not None and (
            not isinstance(duplicate_review_reason, str)
            or not duplicate_review_reason.strip()
            or len(duplicate_review_reason.strip()) > 1000
        ):
            return _error("invalid_duplicate_review", "Add a concise duplicate-review rationale.", 400)
        duplicate_review_reason = (
            duplicate_review_reason.strip()
            if isinstance(duplicate_review_reason, str)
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
                    if item.status != "APPROVED":
                        return _error(
                            "request_not_convertible",
                            "Only approved requests can be converted to a case.",
                            409,
                        )
                    if item.possible_duplicate and not duplicate_review_reason:
                        return _error(
                            "duplicate_review_required",
                            "Record why it is safe to proceed despite the possible-duplicate warning.",
                            409,
                        )
                    if not item.possible_duplicate and duplicate_review_reason:
                        return _error(
                            "invalid_duplicate_review",
                            "A duplicate-review rationale is only accepted for flagged requests.",
                            400,
                        )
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
                        if (
                            organization.status != "draft"
                            or organization.owner_user_id is not None
                            or organization.onboarding_method not in {"SELF_SERVICE", "ASSISTED"}
                            or session.query(OnboardingSubmission.id).filter_by(
                                tenant_id=tenant_id,
                                organization_id=organization.id,
                            ).first() is not None
                        ):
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
                            organization.status != "draft"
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
                        **{key: value for key, value in details.items() if key != "certificate"},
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
                        details={
                            "case_id": case.id,
                            "organization_id": organization.id,
                            **({
                                "possible_duplicate_review_reason": duplicate_review_reason,
                            } if duplicate_review_reason else {}),
                        },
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
                                "possible_duplicate_review_reason": duplicate_review_reason,
                            } if duplicate_review_reason else {}),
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
