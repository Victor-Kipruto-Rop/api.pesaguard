from __future__ import annotations

import hashlib
import json
import logging
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote, urlparse
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from flask import Blueprint, g, jsonify, request
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from auth_rbac import AuthenticationUnavailable, AuthRBAC, get_current_user, require_auth, workspace_has_confirmed_activation, workspace_has_staff_approval
from rate_limiter import rate_limit
from pesaguard_backend_pipeline.communications.mailer import one_time_email_app_origin
from pesaguard_backend_pipeline.communications.onboarding_events import enqueue_onboarding_event_email
from pesaguard_backend_pipeline.data_protection import decrypt_value, encrypt_value
from onboarding_roles import ASSISTED_ONBOARDING_REPRESENTATIVE_ROLES
from models import (
    AuditEvent,
    AssistedOnboardingCase,
    AssistedOnboardingContactActivity,
    AssistedOnboardingFollowUpTask,
    AssistedOnboardingSession,
    OnboardingAppeal,
    OnboardingApplicationDecision,
    OnboardingInAppNotification,
    OnboardingInformationRequest,
    OnboardingReapplication,
    OnboardingPartner,
    OnboardingProvisioningJob,
    OnboardingProvisioningStep,
    OnboardingSubmission,
    OnboardingTimelineEvent,
    OnboardingVerificationRequest,
    OnboardingEvidenceDocument,
    Organization,
    OrganizationApproval,
    OrganizationInvitation,
    OrganizationMembership,
    PartnerReferral,
    PartnerReferralAttribution,
    TenantLifecycleEvent,
    UserAccount,
)

logger = logging.getLogger("pesaguard.onboarding")
bp = Blueprint("onboarding_workflow_routes", __name__, url_prefix="/auth/onboarding")
METHODS = {"SELF_SERVICE", "ASSISTED"}
INFORMATION_REQUEST_SECTIONS = {
    "business_information",
    "organization_details",
    "ownership_contacts",
    "documents",
    "mpesa",
    "security_access",
    "review",
}
MAX_CASE_DETAILS_BYTES = 64 * 1024
CASE_PROFILE_FIELD_LIMITS = {
    "administrator_email": 254,
    "administrator_name": 160,
    "administrator_phone": 16,
    "administrator_title": 120,
    "country": 80,
    "county": 80,
    "description": 4000,
    "estimated_transaction_volume": 120,
    "full_name": 150,
    "job_title": 120,
    "organization_name": 200,
    "organization_size": 120,
    "organization_type": 80,
    "phone": 16,
    "registration_number": 80,
    "website": 2048,
    "work_email": 254,
}
CASE_EMAIL_FIELDS = {"administrator_email", "work_email"}
CASE_PHONE_FIELDS = {"administrator_phone", "phone"}
ASSISTED_ACTIVITY_TYPES = {
    "initial_contact",
    "follow_up_call",
    "email",
    "meeting",
    "video_consultation",
    "business_response",
    "missed_contact",
    "other",
}
ASSISTED_CONTACT_METHODS = {"email", "phone", "meeting", "video", "other"}
ASSISTED_CONTACT_OUTCOMES = {
    "contact_successful",
    "no_response",
    "callback_requested",
    "interested",
    "not_interested",
    "needs_information",
    "postponed",
    "other",
}
ASSISTED_SESSION_TYPES = {"in_person", "video_meeting", "telephone", "other"}
ACTIVE_ASSISTED_SESSION_STATUSES = {"scheduled", "confirmed", "rescheduled"}


def _session_factory():
    from app_4_advanced_features import SessionLocal

    return SessionLocal


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_isoformat(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def _parse_aware_datetime(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(timezone.utc)


def _record_assisted_case_audit(
    session,
    *,
    case: AssistedOnboardingCase,
    actor_user_id: str,
    event_type: str,
    event_id: str,
    details: dict[str, Any],
    now: datetime,
) -> None:
    payload = {"case_id": case.id, "event_id": event_id, **details}
    session.add(AuditEvent(
        id=f"assisted_audit_{uuid.uuid4().hex[:20]}",
        tenant_id=case.tenant_id,
        event_key=f"{event_type}:{event_id}",
        event_type=event_type,
        aggregate_type="assisted_onboarding_case",
        aggregate_id=case.id,
        actor=actor_user_id,
        payload_hash=hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest(),
        details=payload,
        created_at=now,
    ))
    if case.organization_id:
        _event(
            session,
            tenant_id=case.tenant_id,
            organization_id=case.organization_id,
            event_type=event_type,
            idempotency_key=f"{event_type}:{event_id}",
            actor_user_id=actor_user_id,
            visibility="internal",
            details=details,
        )


def _assisted_case_customer_user_id(session, case: AssistedOnboardingCase) -> str | None:
    user_id = None
    if case.invitation_id:
        invitation = session.query(OrganizationInvitation).filter_by(
            id=case.invitation_id,
            tenant_id=case.tenant_id,
            status="accepted",
        ).first()
        if invitation is not None:
            user_id = invitation.accepted_by_user_id
    if not user_id and case.organization_id:
        organization = session.query(Organization).filter_by(
            id=case.organization_id,
            tenant_id=case.tenant_id,
        ).first()
        user_id = organization.owner_user_id if organization is not None else None
    if not user_id:
        return None
    account = session.query(UserAccount.id).filter_by(
        id=user_id,
        tenant_id=case.tenant_id,
        status="active",
    ).first()
    return user_id if account is not None else None


def _principal():
    return getattr(g, "user", None) or get_current_user()


def _tenant_id(principal) -> str:
    return str(getattr(principal, "tenant_id", "") or "").strip()


def _user_id(principal) -> str:
    return str(getattr(principal, "user_id", "") or "").strip()


def _record_provisioning_step(
    session,
    job: OnboardingProvisioningJob,
    step_key: str,
    status: str,
    *,
    now: datetime,
    step_order: int,
    error_code: str | None = None,
) -> None:
    step = session.query(OnboardingProvisioningStep).filter_by(
        tenant_id=job.tenant_id,
        job_id=job.id,
        attempt_number=job.attempt_count,
        step_key=step_key,
    ).with_for_update().first()
    if step is not None:
        if step.status != status or step.error_code != error_code:
            raise RuntimeError("Provisioning step changed after it was recorded.")
        return
    session.add(OnboardingProvisioningStep(
        id=f"provision_step_{uuid.uuid4().hex[:20]}",
        tenant_id=job.tenant_id,
        organization_id=job.organization_id,
        submission_id=job.submission_id,
        job_id=job.id,
        attempt_number=job.attempt_count,
        step_order=step_order,
        step_key=step_key,
        status=status,
        error_code=error_code,
        created_at=now,
        completed_at=now,
    ))


def _email(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    normalized = value.strip().lower()
    return normalized if len(normalized) <= 254 and re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", normalized) else ""


def _slug(value: str) -> str:
    return re.sub(r"-+", "-", re.sub(r"[^a-z0-9]+", "-", value.lower())).strip("-")[:63].strip("-")


def _registration_digest(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    normalized = re.sub(r"[^A-Za-z0-9]", "", value).upper()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest() if normalized else None


def _record_assisted_assignment(
    session,
    *,
    case: AssistedOnboardingCase,
    actor_user_id: str,
    previous_assignee: str | None,
    assigned_user_id: str | None,
    reason: str | None,
    now: datetime,
) -> None:
    details = {
        "previous_assignee_user_id": previous_assignee,
        "assigned_to_user_id": assigned_user_id,
        "reason": reason,
        "action": "unassigned" if assigned_user_id is None else (
            "reassigned" if previous_assignee else "assigned"
        ),
    }
    session.add(AuditEvent(
        id=f"assisted_assignment_{uuid.uuid4().hex[:20]}",
        tenant_id=case.tenant_id,
        event_key=f"assisted-case-assignment:{case.id}:{uuid.uuid4().hex}",
        event_type="assisted_case_assignment_changed",
        aggregate_type="assisted_onboarding_case",
        aggregate_id=case.id,
        actor=actor_user_id,
        payload_hash=hashlib.sha256(
            json.dumps(details, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest(),
        details=details,
        created_at=now,
    ))
    if assigned_user_id:
        _notify(
            session,
            tenant_id=case.tenant_id,
            user_id=assigned_user_id,
            organization_id=case.organization_id,
            notification_type="assisted_case_assignment",
            title="Assisted onboarding case assigned",
            message="A business onboarding case has been assigned to you.",
            href=f"/assisted-onboarding?case={case.id}",
            idempotency_key=f"assisted-case-assignment:{case.id}:{now.isoformat()}",
        )


def _event(
    session,
    *,
    tenant_id: str,
    organization_id: str,
    event_type: str,
    idempotency_key: str,
    actor_user_id: str | None = None,
    submission_id: str | None = None,
    from_status: str | None = None,
    to_status: str | None = None,
    visibility: str = "customer",
    details: dict[str, Any] | None = None,
) -> None:
    existing = session.query(OnboardingTimelineEvent.id).filter_by(
        tenant_id=tenant_id,
        idempotency_key=idempotency_key,
    ).first()
    if existing is not None:
        return
    session.add(OnboardingTimelineEvent(
        id=f"onboard_event_{uuid.uuid4().hex[:20]}",
        tenant_id=tenant_id,
        organization_id=organization_id,
        submission_id=submission_id,
        event_type=event_type,
        from_status=from_status,
        to_status=to_status,
        actor_user_id=actor_user_id,
        visibility=visibility,
        details=details or {},
        idempotency_key=idempotency_key,
        created_at=_now(),
    ))


def _serialize_information_request(item: OnboardingInformationRequest) -> dict[str, Any]:
    request_details = decrypt_value(item.encrypted_request)
    if not isinstance(request_details, dict):
        raise ValueError("Stored information request is invalid.")
    response_details = decrypt_value(item.encrypted_response) if item.encrypted_response else None
    if response_details is not None and not isinstance(response_details, dict):
        raise ValueError("Stored information response is invalid.")
    return {
        "id": item.id,
        "section": item.section,
        "requested_information": str(request_details.get("requested_information") or ""),
        "responsible_party": item.responsible_party,
        "status": item.status,
        "due_at": item.due_at.isoformat() if item.due_at else None,
        "requested_at": item.requested_at.isoformat(),
        "response": str(response_details.get("response") or "") if response_details else None,
        "responded_at": item.responded_at.isoformat() if item.responded_at else None,
        "resolved_at": item.resolved_at.isoformat() if item.resolved_at else None,
    }


def _notify(
    session,
    *,
    tenant_id: str,
    user_id: str,
    organization_id: str | None,
    notification_type: str,
    title: str,
    message: str,
    href: str,
    idempotency_key: str,
) -> None:
    existing = session.query(OnboardingInAppNotification.id).filter_by(
        tenant_id=tenant_id,
        idempotency_key=idempotency_key,
    ).first()
    if existing is not None:
        return
    session.add(OnboardingInAppNotification(
        id=f"onboard_notification_{uuid.uuid4().hex[:20]}",
        tenant_id=tenant_id,
        user_id=user_id,
        organization_id=organization_id,
        notification_type=notification_type,
        title=title,
        message=message,
        href=href,
        idempotency_key=idempotency_key,
        created_at=_now(),
    ))


def _serialize_case(case: AssistedOnboardingCase, *, include_details: bool) -> dict[str, Any]:
    result: dict[str, Any] = {
        "id": case.id,
        "source_request_id": case.source_request_id,
        "organization_id": case.organization_id,
        "assigned_to_user_id": case.assigned_to_user_id,
        "created_by_user_id": case.created_by_user_id,
        "invitation_id": case.invitation_id,
        "status": case.status,
        "created_at": case.created_at.isoformat(),
        "updated_at": case.updated_at.isoformat(),
    }
    if include_details:
        try:
            details = json.loads(decrypt_value(case.encrypted_details))
        except (ValueError, TypeError, json.JSONDecodeError):
            logger.exception("Assisted onboarding case details could not be decrypted (case_id=%s).", case.id)
            raise
        result["details"] = details
    return result


def _serialize_invitation(invitation: OrganizationInvitation) -> dict[str, Any]:
    return {
        "id": invitation.id,
        "email": invitation.email,
        "role": invitation.role,
        "purpose": invitation.purpose,
        "intended_administrator_name": invitation.intended_administrator_name,
        "last_sent_at": invitation.last_sent_at.isoformat() if invitation.last_sent_at else None,
        "resend_count": invitation.resend_count,
        "type": invitation.invitation_type,
        "status": invitation.status,
        "provider_status": invitation.provider_status,
        "purpose": invitation.purpose,
        "intended_administrator_name": invitation.intended_administrator_name,
        "last_sent_at": invitation.last_sent_at.isoformat() if invitation.last_sent_at else None,
        "resend_count": invitation.resend_count,
        "created_at": invitation.created_at.isoformat(),
        "expires_at": invitation.expires_at.isoformat(),
    }


def _invitation_email(
    *,
    invitation_id: str,
    email: str,
    role: str,
    token: str,
    organization_id: str,
    organization_name: str,
    inviter: str,
    app_url: str,
    delivery_event_id: str | None = None,
) -> Any:
    from pesaguard_backend_pipeline.communications.mailer import send_team_invite_email
    return send_team_invite_email(
        to=email,
        invitation_id=invitation_id,
        organization_id=organization_id,
        workspace_name=organization_name,
        invited_by=inviter,
        role=role,
        invite_url=f"{app_url}/accept-invite?token={quote(token, safe='')}",
        expires_in_days=7,
        delivery_event_id=delivery_event_id,
    )


def _onboarding_administrator_is_eligible(session, email, tenant_id, organization_id=None) -> bool:
    accounts = session.query(UserAccount).filter(func.lower(func.trim(UserAccount.email)) == email).limit(2).all()
    if not accounts:
        return True
    if len(accounts) != 1 or accounts[0].tenant_id != tenant_id:
        return False
    account = accounts[0]
    attributes = account.attributes if isinstance(account.attributes, dict) else {}
    current_organization = str(attributes.get("organization_id") or "").strip()
    return not current_organization or current_organization == organization_id


def _administrator_conflict():
    return jsonify({
        "error": "assisted_administrator_account_conflict",
        "message": "This administrator already has an incompatible workspace identity. Choose another authorized administrator or contact support.",
    }), 409


def _make_organization_and_invitation(
    session,
    *,
    tenant_id: str,
    actor_user_id: str,
    organization_name: str,
    administrator_email: str,
    registration_number: str | None = None,
    assisted_case_id: str | None = None,
    existing_organization_id: str | None = None,
    onboarding_method: str = "ASSISTED",
    intended_administrator_name: str | None = None,
) -> tuple[Organization, OrganizationInvitation, str]:
    if onboarding_method not in METHODS:
        raise ValueError("invalid onboarding method")
    name = organization_name.strip()
    email = _email(administrator_email)
    slug = _slug(name)
    if not name or len(name) > 160 or not email or not slug:
        raise ValueError("invalid organization or administrator")
    digest = _registration_digest(registration_number)
    organization = None
    if existing_organization_id:
        organization = session.query(Organization).filter_by(
            id=existing_organization_id,
            tenant_id=tenant_id,
        ).with_for_update().first()
        if (
            organization is None
            or organization.status != "draft"
            or organization.onboarding_method != "ASSISTED"
        ):
            raise ValueError("assisted organization is unavailable")
        if digest and organization.registration_number_digest != digest:
            raise ValueError("assisted organization registration does not match")
    else:
        duplicate_query = session.query(Organization.id).filter(
            Organization.tenant_id == tenant_id,
            Organization.slug == slug,
        )
        if duplicate_query.first() is not None:
            raise ValueError("organization already exists")
        if digest and session.query(Organization.id).filter_by(
            tenant_id=tenant_id,
            registration_number_digest=digest,
        ).first() is not None:
            raise ValueError("organization already exists")

        organization = Organization(
            id=f"org_{uuid.uuid4().hex[:12]}",
            tenant_id=tenant_id,
            name=name,
            slug=slug,
            owner_user_id=None,
            onboarding_method=onboarding_method,
            registration_number_digest=digest,
            status="draft",
            settings={
                "onboarding_state": {
                    "current_step": "welcome",
                    "activation_status": "DRAFT",
                },
                "activation": {"status": "DRAFT"},
            },
            created_at=_now(),
            updated_at=_now(),
        )
    token = secrets.token_urlsafe(32)
    invitation = OrganizationInvitation(
        id=f"invite_{uuid.uuid4().hex[:16]}",
        tenant_id=tenant_id,
        organization_id=organization.id,
        email=email,
        role="admin",
        invitation_type="onboarding_admin",
        assisted_case_id=assisted_case_id,
        purpose="ASSISTED_ONBOARDING_ADMIN",
        intended_administrator_name=(intended_administrator_name or "").strip() or None,
        token_digest=hashlib.sha256(token.encode("utf-8")).hexdigest(),
        status="pending",
        provider_status="unknown",
        invited_by_user_id=actor_user_id,
        created_at=_now(),
        expires_at=_now() + timedelta(days=7),
    )
    if existing_organization_id is None:
        session.add(organization)
    session.add(invitation)
    session.flush()
    _event(
        session,
        tenant_id=tenant_id,
        organization_id=organization.id,
        event_type="onboarding_started",
        idempotency_key=f"onboarding-start:{organization.id}",
        actor_user_id=actor_user_id,
        to_status="INVITED",
        visibility="customer",
        details={"method": onboarding_method},
    )
    return organization, invitation, token


def _create_invited_submission(
    session,
    *,
    tenant_id: str,
    organization: Organization,
    invitation: OrganizationInvitation,
    applicant_user_id: str,
    assisted_case_id: str | None = None,
    onboarding_method: str = "ASSISTED",
) -> OnboardingSubmission:
    existing = session.query(OnboardingSubmission).filter_by(
        tenant_id=tenant_id,
        organization_id=organization.id,
    ).first()
    if existing is not None:
        return existing
    now = _now()
    application_reference = f"PG-{now:%Y%m%d}-{uuid.uuid4().hex[:12].upper()}"
    workflow = OrganizationApproval(
        id=f"approval_{uuid.uuid4().hex[:16]}",
        tenant_id=tenant_id,
        organization_id=organization.id,
        request_type="onboarding_submission",
        requested_by=applicant_user_id,
        status="pending",
        reason="Organization onboarding application awaiting administrator completion.",
        approval_metadata={
            "method": onboarding_method,
            "invitation_id": invitation.id,
        },
        created_at=now,
    )
    session.add(workflow)
    session.flush()
    submission = OnboardingSubmission(
        id=f"onboard_submission_{uuid.uuid4().hex[:20]}",
        tenant_id=tenant_id,
        organization_id=organization.id,
        requested_by_user_id=applicant_user_id,
        application_reference=application_reference,
        onboarding_method=onboarding_method,
        application_status="INVITED",
        current_step="welcome",
        organization_verification_status="NOT_STARTED",
        provisioning_status="NOT_STARTED",
        integration_status="NOT_CONFIGURED",
        review_status="pending",
        customer_status_explanation="Your organization setup invitation is ready.",
        invitation_id=invitation.id,
        assisted_case_id=assisted_case_id,
        metadata_json={
            "method": onboarding_method, "invitation_id": invitation.id,
            "assisted_invitation_created_by": invitation.invited_by_user_id,
        },
        activation_workflow_id=workflow.id,
        idempotency_key=f"invited-onboarding:{invitation.id}",
        status="queued",
        created_at=now,
        updated_at=now,
    )
    session.add(submission)
    session.flush()
    return submission


_ASSISTED_NEW_ASSIGNMENT_ROLES = {"operations", "platform-admin"}
_ASSISTED_DRAFT_APPLICATION_STATES = {"DRAFT", "INVITED", "IN_PROGRESS"}
_ASSISTED_TERMINAL_CASE_STATES = {"closed", "cancelled", "active", "rejected", "withdrawn"}
_ASSISTED_CASE_STAGES = {
    "SUBMITTED": "submitted",
    "UNDER_REVIEW": "under_review",
    "ACTION_REQUIRED": "action_required",
    "APPROVED": "approved",
    "PROVISIONING": "provisioning",
    "PROVISIONING_FAILED": "approved",
    "ACTIVE": "active",
    "REJECTED": "rejected",
    "WITHDRAWN": "withdrawn",
}


class AssistedAdministratorConflict(Exception):
    """An existing identity cannot claim this administrator invitation."""


class AssistedHandoffConflict(ValueError):
    """An invitation or case no longer matches an editable assisted application."""


def _assisted_case_for_submission(session, submission, *, lock=False):
    if submission.onboarding_method != "ASSISTED" or not submission.assisted_case_id:
        return None
    query = session.query(AssistedOnboardingCase).filter_by(
        id=submission.assisted_case_id,
        tenant_id=submission.tenant_id,
        organization_id=submission.organization_id,
    )
    return query.with_for_update().first() if lock else query.first()


def _assisted_case_preparers(session, case) -> set[str]:
    preparers = {value for value in (case.created_by_user_id, case.assigned_to_user_id) if value}
    for event in session.query(AuditEvent).filter_by(
        tenant_id=case.tenant_id, aggregate_type="assisted_onboarding_case", aggregate_id=case.id,
        event_type="assisted_case_assignment_changed",
    ):
        if isinstance(event.details, dict):
            preparers.update(
                value for value in (
                    event.details.get("previous_assignee_user_id"), event.details.get("assigned_to_user_id"),
                ) if isinstance(value, str) and value
            )
    return preparers


def _accepted_assisted_owner(session, submission, case, organization, *, include_terminal=False) -> bool:
    if (
        case is None or organization is None
        or (not include_terminal and case.status in _ASSISTED_TERMINAL_CASE_STATES)
        or not case.invitation_id or organization.owner_user_id != submission.requested_by_user_id
    ):
        return False
    return session.query(OrganizationInvitation.id).filter_by(
        id=case.invitation_id, tenant_id=submission.tenant_id, organization_id=submission.organization_id,
        invitation_type="onboarding_admin", status="accepted", accepted_by_user_id=submission.requested_by_user_id,
        assisted_case_id=case.id, revoked_at=None,
    ).filter(OrganizationInvitation.accepted_at.is_not(None)).first() is not None


def sync_assisted_case_stage(session, submission, *, case=None):
    """Project application-owned stages to the scoped staff case in the caller's transaction."""
    stage = _ASSISTED_CASE_STAGES.get(submission.application_status)
    if submission.onboarding_method != "ASSISTED" or stage is None:
        return
    case = case or _assisted_case_for_submission(session, submission, lock=True)
    if case is None or case.status in {"cancelled", "closed"}:
        raise AssistedHandoffConflict("Assisted case unavailable")
    case.status = stage
    case.updated_at = _now()


def claim_assisted_invited_application(session, *, invitation, organization, applicant_user_id):
    """Bind the exact pre-submission invitation to its authenticated applicant."""
    if (
        invitation.invitation_type != "onboarding_admin"
        or invitation.purpose != "ASSISTED_ONBOARDING_ADMIN"
        or organization.onboarding_method != "ASSISTED"
        or organization.status != "draft"
        or organization.owner_user_id not in {None, applicant_user_id}
        or invitation.tenant_id != organization.tenant_id
        or invitation.organization_id != organization.id
        or invitation.status not in {"pending", "accepted"}
        or (invitation.status == "accepted" and invitation.accepted_by_user_id != applicant_user_id)
    ):
        raise AssistedHandoffConflict("Invitation and organization do not match")
    case = None
    if invitation.assisted_case_id:
        case = session.query(AssistedOnboardingCase).filter_by(
            id=invitation.assisted_case_id, tenant_id=organization.tenant_id,
            organization_id=organization.id, invitation_id=invitation.id,
        ).with_for_update().first()
        if case is None or case.status in _ASSISTED_TERMINAL_CASE_STATES:
            raise AssistedHandoffConflict("Case is not available")
    elif session.query(AssistedOnboardingCase.id).filter_by(
        organization_id=organization.id, tenant_id=organization.tenant_id,
    ).first() is not None:
        raise AssistedHandoffConflict("Organization already belongs to an assisted case")

    submission = _latest_organization_application(session, organization.id, lock=True)
    if submission is not None and (
        submission.assisted_case_id != invitation.assisted_case_id
        or submission.invitation_id != invitation.id
        or submission.onboarding_method != "ASSISTED"
        or submission.application_status not in _ASSISTED_DRAFT_APPLICATION_STATES
        or submission.submitted_at is not None
        or submission.queue_job_id is not None
        or submission.requested_by_user_id not in {applicant_user_id, invitation.invited_by_user_id}
    ):
        raise AssistedHandoffConflict("Application is not claimable")
    if case is None:
        case = AssistedOnboardingCase(
            id=f"assist_{uuid.uuid4().hex[:20]}", tenant_id=organization.tenant_id,
            organization_id=organization.id, invitation_id=invitation.id,
            created_by_user_id=invitation.invited_by_user_id, status="awaiting_administrator",
            encrypted_details=encrypt_value(json.dumps({
                "organization_name": organization.name, "administrator_email": invitation.email,
            })),
        )
        session.add(case)
        session.flush()
        invitation.assisted_case_id = case.id
        if submission is not None:
            submission.assisted_case_id = case.id
    if submission is None:
        submission = _create_invited_submission(
            session, tenant_id=organization.tenant_id, organization=organization,
            invitation=invitation, applicant_user_id=applicant_user_id, assisted_case_id=case.id,
        )
    workflow = session.query(OrganizationApproval).filter_by(
        id=submission.activation_workflow_id, tenant_id=organization.tenant_id, organization_id=organization.id,
        request_type="onboarding_submission", status="pending",
    ).with_for_update().first()
    if workflow is None or workflow.requested_by not in {applicant_user_id, invitation.invited_by_user_id}:
        raise AssistedHandoffConflict("Approval workflow is not claimable")

    now = _now()
    provenance = dict(submission.metadata_json or {})
    provenance.setdefault("assisted_invitation_created_by", invitation.invited_by_user_id)
    provenance["assisted_claimed_by"] = applicant_user_id
    submission.metadata_json = provenance
    submission.requested_by_user_id = applicant_user_id
    submission.application_status = "IN_PROGRESS"
    submission.customer_status_explanation = "Your assisted application is ready for you to complete."
    submission.updated_at = now
    workflow.requested_by = applicant_user_id
    workflow.approval_metadata = {
        **dict(workflow.approval_metadata or {}),
        "application_reference": submission.application_reference,
        "submission_id": submission.id,
        "invitation_id": invitation.id,
        "invited_by_user_id": invitation.invited_by_user_id,
    }
    case.status = "in_progress"
    case.updated_at = now
    return submission, case


def _latest_organization_application(session, organization_id, *, lock=False):
    query = session.query(OnboardingSubmission).join(
        Organization,
        (Organization.id == OnboardingSubmission.organization_id)
        & (Organization.tenant_id == OnboardingSubmission.tenant_id),
    ).filter(Organization.id == organization_id).order_by(
        OnboardingSubmission.created_at.desc(), OnboardingSubmission.id.desc(),
    )
    return query.with_for_update(of=OnboardingSubmission).first() if lock else query.first()


def _latest_further_verification_request(session, submission, *, lock=False):
    query = session.query(OnboardingVerificationRequest).filter_by(
        tenant_id=submission.tenant_id,
        organization_id=submission.organization_id,
        submission_id=submission.id,
    ).order_by(OnboardingVerificationRequest.requested_at.desc(), OnboardingVerificationRequest.id.desc())
    return query.with_for_update().first() if lock else query.first()


def _organization_document_verification_status(session, submission):
    # Further verification is supplemental; only the base document reviewer
    # may set the independent organization verification record on the owner.
    owner = session.query(UserAccount).filter_by(
        tenant_id=submission.tenant_id, id=submission.requested_by_user_id,
    ).first()
    attributes = owner.attributes if owner and isinstance(owner.attributes, dict) else {}
    verification = attributes.get("organization_verification")
    status = verification.get("status") if isinstance(verification, dict) else None
    return {"verified": "VERIFIED", "not_required": "NOT_REQUIRED", "rejected": "REJECTED"}.get(
        status if isinstance(status, str) else None, "SUBMITTED",
    )


def _current_further_verification_evidence(
    session, submission, *, uploaded_after=None, uploaded_by=None, usable_only=False,
):
    document = OnboardingEvidenceDocument
    own_org = (document.organization_id == submission.organization_id) | document.organization_id.is_(None)
    scope = (document.user_id == submission.requested_by_user_id) & own_org & document.assisted_case_id.is_(None)
    if submission.onboarding_method == "ASSISTED" and submission.assisted_case_id:
        if session.query(AssistedOnboardingCase.id).filter_by(
            id=submission.assisted_case_id, tenant_id=submission.tenant_id, organization_id=submission.organization_id,
        ).first() is not None:
            scope = scope | (
                (document.assisted_case_id == submission.assisted_case_id)
                & (document.organization_id == submission.organization_id)
            )
    query = session.query(document).filter(
        document.tenant_id == submission.tenant_id,
        document.is_current.is_(True),
        document.storage_status == "stored",
        scope,
    )
    if uploaded_after is not None:
        query = query.filter(document.uploaded_at > uploaded_after)
    if uploaded_by is not None:
        query = query.filter(document.uploaded_at <= uploaded_by)
    if usable_only:
        query = query.filter(
            document.verification_status.notin_(("REJECTED", "REUPLOAD_REQUIRED", "EXPIRED")),
            (document.expires_at.is_(None) | (document.expires_at > _now())),
        )
    return query.order_by(document.uploaded_at.asc(), document.id.asc()).all()


def _missing_further_verification_evidence(verification_request, documents):
    required = {
        item.strip().lower() for item in (verification_request.requirements or [])
        if isinstance(item, str) and item.strip()
    }
    return sorted(required - {document.document_type for document in documents})


def _bind_provisioning_job(job, submission, now):
    if job.submission_id == submission.id:
        return
    # The database permits a single job row per organization. Preserve its old
    # append-only steps and monotonic attempt numbers, but don't inherit success.
    job.submission_id = submission.id
    job.idempotency_key = f"onboarding-provision:{submission.id}"
    job.status = "queued"
    job.updated_at = now
    job.completed_at = None
    job.last_error_code = None


def _activate_workspace(session, submission: OnboardingSubmission, actor_user_id: str) -> bool:
    organization = session.query(Organization).filter_by(
        id=submission.organization_id,
        tenant_id=submission.tenant_id,
    ).with_for_update().first()
    if organization is None or organization.owner_user_id != submission.requested_by_user_id:
        return False
    latest = _latest_organization_application(session, organization.id)
    if latest is None or latest.id != submission.id:
        return False
    assisted_case = _assisted_case_for_submission(session, submission, lock=True)
    if submission.onboarding_method == "ASSISTED" and (
        assisted_case is None or assisted_case.status in _ASSISTED_TERMINAL_CASE_STATES
    ):
        return False
    further = _latest_further_verification_request(session, submission)
    if further is not None and further.status != "SATISFIED":
        return False
    owner = session.query(UserAccount).filter_by(
        id=organization.owner_user_id,
        tenant_id=organization.tenant_id,
    ).with_for_update().first()
    if owner is None:
        return False
    verification = (owner.attributes or {}).get("organization_verification", {})
    if not isinstance(verification, dict) or verification.get("status") not in {"verified", "not_required"}:
        return False
    if submission.application_status != "APPROVED":
        return False
    if submission.organization_verification_status not in {"VERIFIED", "NOT_REQUIRED"}:
        return False
    # The decision and activation may commit together. Flush before checking
    # the latest staff decision, including sessions configured without autoflush.
    session.flush()
    if not workspace_has_staff_approval(session, organization, submission):
        return False

    now = _now()
    job = session.query(OnboardingProvisioningJob).filter_by(
        tenant_id=submission.tenant_id,
        organization_id=organization.id,
    ).with_for_update().first()
    if job is None:
        job = OnboardingProvisioningJob(
            id=f"provision_{uuid.uuid4().hex[:20]}",
            tenant_id=submission.tenant_id,
            organization_id=organization.id,
            submission_id=submission.id,
            status="processing",
            attempt_count=1,
            idempotency_key=f"onboarding-provision:{submission.id}",
            created_at=now,
            updated_at=now,
        )
        session.add(job)
        session.flush()
    else:
        _bind_provisioning_job(job, submission, now)
    if job.status == "completed":
        # A prior app's completed job is reset by _bind_provisioning_job.
        return False
    if job.status != "processing":
        job.status = "processing"
        job.attempt_count += 1
        job.last_error_code = None
        job.updated_at = now

    membership = session.query(OrganizationMembership).filter_by(
        tenant_id=submission.tenant_id,
        organization_id=organization.id,
        user_id=owner.id,
    ).with_for_update().first()
    if membership is None:
        session.add(OrganizationMembership(
            id=f"member_{uuid.uuid4().hex[:12]}",
            tenant_id=submission.tenant_id,
            user_id=owner.id,
            organization_id=organization.id,
            role="owner",
            active=True,
            created_at=now,
        ))
    else:
        membership.role = "owner"
        membership.active = True

    settings = dict(organization.settings or {})
    settings.setdefault("default_currency", "KES")
    settings.setdefault("time_zone", "Africa/Nairobi")
    activation = dict(settings.get("activation") or {})
    activation.update({
        "status": "ACTIVE",
        "activated_at": now.isoformat(),
        "activated_by_user_id": actor_user_id,
    })
    settings["activation"] = activation
    organization.settings = settings
    organization.status = "active"
    organization.updated_at = now
    submission.application_status = "ACTIVE"
    submission.provisioning_status = "ACTIVE"
    submission.updated_at = now
    sync_assisted_case_stage(session, submission, case=assisted_case)
    job.status = "completed"
    job.completed_at = now
    job.updated_at = now
    _event(
        session,
        tenant_id=submission.tenant_id,
        organization_id=organization.id,
        submission_id=submission.id,
        event_type="workspace_activated",
        idempotency_key=f"workspace-activated:{submission.id}",
        actor_user_id=actor_user_id,
        from_status="PROVISIONING",
        to_status="ACTIVE",
        visibility="customer",
    )
    _notify(
        session,
        tenant_id=submission.tenant_id,
        user_id=owner.id,
        organization_id=organization.id,
        notification_type="workspace_activated",
        title="Your workspace is ready",
        message="Organization verification is complete and your workspace is active.",
        href="/",
        idempotency_key=f"workspace-activated:{submission.id}",
    )
    enqueue_onboarding_event_email(
        session,
        tenant_id=submission.tenant_id,
        user_id=owner.id,
        organization_id=organization.id,
        application_reference=submission.application_reference,
        event_type="workspace_activated",
        event_key=f"workspace-activated:{submission.id}",
    )
    for step_order, step_key in enumerate((
        "organization_validation",
        "administrator_membership",
        "tenant_defaults",
        "tenant_activation",
        "activation_notification",
        "provisioning_completion",
    ), start=1):
        _record_provisioning_step(
            session,
            job,
            step_key,
            "completed",
            now=now,
            step_order=step_order,
        )
    return True


@bp.get("/invitations/validate/<token>")
@rate_limit(max_requests_per_minute=20, endpoint_name="onboarding_invitation_preview")
def validate_onboarding_invitation(token: str):
    def unavailable():
        return jsonify({"error": "invitation_unavailable", "message": "This invitation is invalid or expired."}), 404

    if not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", token):
        return unavailable()
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with _session_factory()() as session:
        invitation = session.query(OrganizationInvitation).filter_by(token_digest=digest).first()
        if invitation is None:
            return unavailable()
        organization = session.query(Organization).filter_by(
            id=invitation.organization_id,
            tenant_id=invitation.tenant_id,
        ).first()
        expires_at = invitation.expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        if (
            organization is None or invitation.status != "pending" or expires_at <= _now()
            or invitation.accepted_at is not None or invitation.revoked_at is not None
        ):
            return unavailable()
        if invitation.invitation_type == "team":
            if not workspace_has_confirmed_activation(session, organization):
                return unavailable()
        elif invitation.invitation_type == "onboarding_admin":
            if organization.status != "draft" or organization.onboarding_method != "ASSISTED":
                return unavailable()
            if invitation.assisted_case_id:
                case = session.query(AssistedOnboardingCase).filter_by(
                    id=invitation.assisted_case_id, tenant_id=invitation.tenant_id,
                    organization_id=invitation.organization_id, invitation_id=invitation.id,
                ).one_or_none()
                if case is None or case.status in _ASSISTED_TERMINAL_CASE_STATES:
                    return unavailable()
        else:
            return unavailable()
        return jsonify({
            "organization_name": organization.name,
            "role": invitation.role,
            "expires_at": expires_at.isoformat(),
            "method": organization.onboarding_method,
            "type": invitation.invitation_type,
        }), 200


@bp.post("/admin/invitations")
@require_auth("manage:all_tenants")
def create_onboarding_invitation():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "invalid_invitation"}), 400
    organization_name = str(payload.get("organization_name") or "").strip()
    administrator_email = _email(payload.get("administrator_email") or payload.get("email"))
    role = str(payload.get("role") or "admin").strip()
    administrator_name = str(payload.get("administrator_name") or "").strip() or None
    registration_number = str(payload.get("registration_number") or "").strip() or None
    if not organization_name or len(organization_name) > 160:
        return jsonify({"error": "invalid_invitation"}), 400
    if not administrator_email or role not in {"admin", "finance", "read-only"}:
        return jsonify({"error": "invalid_invitation"}), 400
    try:
        app_url = one_time_email_app_origin()
    except ValueError:
        return jsonify({"error": "invitation_email_unavailable"}), 503
    actor = _principal()
    try:
        with _session_factory()() as session:
            with session.begin():
                if not _onboarding_administrator_is_eligible(session, administrator_email, _tenant_id(actor)):
                    return _administrator_conflict()
                existing = session.query(OrganizationInvitation).join(
                    Organization,
                    Organization.id == OrganizationInvitation.organization_id,
                ).filter(
                    OrganizationInvitation.email == administrator_email,
                    OrganizationInvitation.status == "pending",
                    OrganizationInvitation.expires_at > _now(),
                    OrganizationInvitation.invitation_type == "onboarding_admin",
                ).first()
                if existing is not None:
                    return jsonify({"error": "duplicate_pending_invitation"}), 409
                organization, invitation, token = _make_organization_and_invitation(
                    session,
                    tenant_id=_tenant_id(actor),
                    actor_user_id=_user_id(actor),
                    organization_name=organization_name,
                    administrator_email=administrator_email,
                    registration_number=registration_number,
                    onboarding_method="ASSISTED",
                    intended_administrator_name=administrator_name,
                )
                invitation.role = role
                snapshot = _serialize_managed_invitation(
                    invitation,
                    organization,
                    None,
                )
        result = _invitation_email(
            invitation_id=invitation.id,
            email=administrator_email,
            role=role,
            token=token,
            organization_id=organization.id,
            organization_name=organization_name,
            inviter=_user_id(actor),
            app_url=app_url,
        )
        with _session_factory()() as session:
            with session.begin():
                stored = session.query(OrganizationInvitation).filter_by(
                    id=invitation.id,
                ).with_for_update().first()
                if stored is not None:
                    stored.provider_status = "accepted" if result.ok else "failed"
                    stored.last_sent_at = _now()
                    _event(
                        session,
                        tenant_id=stored.tenant_id,
                        organization_id=stored.organization_id,
                        event_type="invitation_sent",
                        idempotency_key=f"onboarding-invitation-sent:{stored.id}",
                        actor_user_id=_user_id(actor),
                        details={"provider_status": stored.provider_status},
                        visibility="internal",
                    )
        return jsonify({
            "invitation": snapshot,
            "email_provider_accepted": bool(result.ok),
            "delivery_confirmed": False,
        }), 201
    except ValueError:
        return jsonify({"error": "invalid_invitation"}), 400
    except IntegrityError:
        return jsonify({"error": "duplicate_invitation"}), 409
    except SQLAlchemyError:
        logger.exception("Onboarding invitation creation failed.")
        return jsonify({"error": "invitation_create_unavailable"}), 503


def _serialize_managed_invitation(
    invitation: OrganizationInvitation,
    organization: Organization,
    submission: OnboardingSubmission | None,
) -> dict[str, Any]:
    return {
        "id": invitation.id,
        "organization_id": organization.id,
        "organization_name": organization.name,
        "email": invitation.email,
        "role": invitation.role,
        "status": invitation.status,
        "provider_status": invitation.provider_status,
        "created_by_user_id": invitation.invited_by_user_id,
        "created_at": invitation.created_at.isoformat(),
        "expires_at": invitation.expires_at.isoformat(),
        "accepted_at": invitation.accepted_at.isoformat() if invitation.accepted_at else None,
        "revoked_at": invitation.revoked_at.isoformat() if invitation.revoked_at else None,
        "accepted_by_user_id": invitation.accepted_by_user_id,
        "application_reference": submission.application_reference if submission else None,
    }


@bp.get("/admin/invitations/summary")
@require_auth("manage:all_tenants")
def onboarding_invitation_summary():
    now = _now()
    with _session_factory()() as session:
        invitations = session.query(OrganizationInvitation).filter_by(
            invitation_type="onboarding_admin",
        )
        return jsonify({
            "total": invitations.count(),
            "pending_acceptance": invitations.filter(
                OrganizationInvitation.status == "pending",
                OrganizationInvitation.expires_at > now,
            ).count(),
            "accepted": invitations.filter_by(status="accepted").count(),
            "expired": invitations.filter(
                (OrganizationInvitation.status == "expired")
                | (
                    (OrganizationInvitation.status == "pending")
                    & (OrganizationInvitation.expires_at <= now)
                ),
            ).count(),
            "revoked": invitations.filter_by(status="revoked").count(),
            "email_provider_accepted": invitations.filter_by(provider_status="accepted").count(),
            "email_delivery_failed": invitations.filter_by(provider_status="failed").count(),
            "expiring_soon": invitations.filter(
                OrganizationInvitation.status == "pending",
                OrganizationInvitation.expires_at > now,
                OrganizationInvitation.expires_at <= now + timedelta(days=3),
            ).count(),
        }), 200


@bp.get("/admin/invitations")
@require_auth("manage:all_tenants")
def list_onboarding_invitations():
    status = str(request.args.get("status") or "").strip().lower()
    if status and status not in {"pending", "accepted", "expired", "revoked"}:
        return jsonify({"error": "invalid_invitation_status"}), 400
    try:
        limit = min(100, max(1, int(request.args.get("limit", "50"))))
        offset = max(0, int(request.args.get("offset", "0")))
    except ValueError:
        return jsonify({"error": "invalid_pagination"}), 400

    now = _now()
    with _session_factory()() as session:
        query = session.query(
            OrganizationInvitation,
            Organization,
            OnboardingSubmission,
        ).join(
            Organization,
            (Organization.id == OrganizationInvitation.organization_id)
            & (Organization.tenant_id == OrganizationInvitation.tenant_id),
        ).outerjoin(
            OnboardingSubmission,
            (OnboardingSubmission.organization_id == Organization.id)
            & (OnboardingSubmission.tenant_id == Organization.tenant_id),
        ).filter(
            OrganizationInvitation.invitation_type == "onboarding_admin",
        )
        if status == "expired":
            query = query.filter(
                (OrganizationInvitation.status == "expired")
                | (
                    (OrganizationInvitation.status == "pending")
                    & (OrganizationInvitation.expires_at <= now)
                ),
            )
        elif status == "pending":
            query = query.filter(
                OrganizationInvitation.status == "pending",
                OrganizationInvitation.expires_at > now,
            )
        elif status:
            query = query.filter(OrganizationInvitation.status == status)

        total = query.count()
        rows = query.order_by(
            OrganizationInvitation.created_at.desc(),
        ).offset(offset).limit(limit).all()
        return jsonify({
            "items": [
                _serialize_managed_invitation(invitation, organization, submission)
                for invitation, organization, submission in rows
            ],
            "total": total,
            "limit": limit,
            "offset": offset,
        }), 200


@bp.get("/admin/invitations/<invitation_id>")
@require_auth("manage:all_tenants")
def get_onboarding_invitation(invitation_id: str):
    with _session_factory()() as session:
        row = session.query(
            OrganizationInvitation,
            Organization,
            OnboardingSubmission,
        ).join(
            Organization,
            (Organization.id == OrganizationInvitation.organization_id)
            & (Organization.tenant_id == OrganizationInvitation.tenant_id),
        ).outerjoin(
            OnboardingSubmission,
            (OnboardingSubmission.organization_id == Organization.id)
            & (OnboardingSubmission.tenant_id == Organization.tenant_id),
        ).filter(
            OrganizationInvitation.id == invitation_id,
            OrganizationInvitation.invitation_type == "onboarding_admin",
        ).first()
        if row is None:
            return jsonify({"error": "invitation_not_found"}), 404
        invitation, organization, submission = row
        return jsonify({
            "invitation": _serialize_managed_invitation(invitation, organization, submission),
        }), 200


@bp.post("/admin/invitations/<invitation_id>/revoke")
@require_auth("manage:all_tenants")
def revoke_onboarding_invitation(invitation_id: str):
    actor = _principal()
    now = _now()
    try:
        with _session_factory()() as session:
            with session.begin():
                invitation = session.query(OrganizationInvitation).filter_by(
                    id=invitation_id,
                    invitation_type="onboarding_admin",
                ).with_for_update().first()
                if invitation is None:
                    return jsonify({"error": "invitation_not_found"}), 404
                if invitation.status == "revoked":
                    return jsonify({"invitation_id": invitation.id, "status": "revoked"}), 200
                if invitation.status != "pending":
                    return jsonify({"error": "invitation_not_revokeable"}), 409
                expires_at = invitation.expires_at
                if expires_at.tzinfo is None:
                    expires_at = expires_at.replace(tzinfo=timezone.utc)
                if expires_at <= now:
                    invitation.status = "expired"
                    return jsonify({"error": "invitation_expired"}), 409
                invitation.status = "revoked"
                invitation.revoked_at = now
                _event(
                    session,
                    tenant_id=invitation.tenant_id,
                    organization_id=invitation.organization_id,
                    event_type="invitation_revoked",
                    idempotency_key=f"onboarding-invitation-revoked:{invitation.id}",
                    actor_user_id=_user_id(actor),
                    from_status="PENDING",
                    to_status="REVOKED",
                    visibility="internal",
                )
        return jsonify({"invitation_id": invitation_id, "status": "revoked"}), 200
    except SQLAlchemyError:
        logger.exception("Onboarding invitation revocation failed (invitation_id=%s).", invitation_id)
        return jsonify({"error": "invitation_revoke_unavailable"}), 503


@bp.post("/admin/invitations/<invitation_id>/resend")
@require_auth("manage:all_tenants")
def resend_onboarding_invitation(invitation_id: str):
    try:
        app_url = one_time_email_app_origin()
    except ValueError:
        return jsonify({"error": "invitation_email_unavailable"}), 503
    actor = _principal()
    token = secrets.token_urlsafe(32)
    token_digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    now = _now()
    try:
        with _session_factory()() as session:
            with session.begin():
                invitation = session.query(OrganizationInvitation).filter_by(
                    id=invitation_id,
                    invitation_type="onboarding_admin",
                ).with_for_update().first()
                if invitation is None:
                    return jsonify({"error": "invitation_not_found"}), 404
                expires_at = invitation.expires_at
                if expires_at.tzinfo is None:
                    expires_at = expires_at.replace(tzinfo=timezone.utc)
                if invitation.status != "pending" or expires_at <= now:
                    return jsonify({"error": "invitation_not_resendable"}), 409
                organization = session.query(Organization).filter_by(
                    id=invitation.organization_id,
                    tenant_id=invitation.tenant_id,
                ).first()
                if organization is None:
                    return jsonify({"error": "invitation_not_found"}), 404
                if organization.status != "draft":
                    return jsonify({"error": "invitation_not_resendable"}), 409
                if invitation.assisted_case_id:
                    case = session.query(AssistedOnboardingCase).filter_by(
                        id=invitation.assisted_case_id, tenant_id=invitation.tenant_id,
                        organization_id=organization.id, invitation_id=invitation.id,
                    ).first()
                    if case is None or case.status in _ASSISTED_TERMINAL_CASE_STATES:
                        return jsonify({"error": "invitation_not_resendable"}), 409
                if not _onboarding_administrator_is_eligible(
                    session, _email(invitation.email), invitation.tenant_id, organization.id,
                ):
                    return _administrator_conflict()
                invitation.token_digest = token_digest
                invitation.expires_at = now + timedelta(days=7)
                invitation.provider_status = "unknown"
                invitation_snapshot = {
                    "id": invitation.id,
                    "email": invitation.email,
                    "role": invitation.role,
                }
                organization_snapshot = {
                    "id": organization.id,
                    "name": organization.name,
                }
        result = _invitation_email(
            invitation_id=invitation_snapshot["id"],
            email=invitation_snapshot["email"],
            role=invitation_snapshot["role"],
            token=token,
            organization_id=organization_snapshot["id"],
            organization_name=organization_snapshot["name"],
            inviter=_user_id(actor),
            app_url=app_url,
            # A rotated link is a different email from the original invite.
            # Reuse the key only for retries of this exact delivery.
            delivery_event_id=f"resend-{token_digest[:24]}",
        )
        with _session_factory()() as session:
            with session.begin():
                stored = session.query(OrganizationInvitation).filter_by(
                    id=invitation_id,
                    invitation_type="onboarding_admin",
                ).with_for_update().first()
                if stored is not None and stored.status == "pending":
                    stored.provider_status = "accepted" if result.ok else "failed"
                    stored.last_sent_at = now
                    stored.resend_count = int(stored.resend_count or 0) + 1
                    _event(
                        session,
                        tenant_id=stored.tenant_id,
                        organization_id=stored.organization_id,
                        event_type="invitation_resent",
                        idempotency_key=(
                            f"onboarding-invitation-resent:{stored.id}:{now.isoformat()}"
                        ),
                        actor_user_id=_user_id(actor),
                        details={
                            "provider_status": stored.provider_status,
                        },
                        visibility="internal",
                    )
        if not result.ok:
            return jsonify({"error": "invitation_email_unavailable"}), 503
        with _session_factory()() as session:
            stored = session.query(OrganizationInvitation).filter_by(
                id=invitation_id,
                invitation_type="onboarding_admin",
            ).first()
            if stored is None:
                return jsonify({"error": "invitation_not_found"}), 404
            organization = session.query(Organization).filter_by(
                id=stored.organization_id,
                tenant_id=stored.tenant_id,
            ).first()
            submission = session.query(OnboardingSubmission).filter_by(
                organization_id=stored.organization_id,
                tenant_id=stored.tenant_id,
            ).first()
            if organization is None:
                return jsonify({"error": "invitation_not_found"}), 404
            response = _serialize_managed_invitation(stored, organization, submission)
        return jsonify({
            "invitation": response,
            "email_provider_accepted": True,
            "delivery_confirmed": False,
        }), 200
    except SQLAlchemyError:
        logger.exception("Onboarding invitation resend failed (invitation_id=%s).", invitation_id)
        return jsonify({"error": "invitation_resend_unavailable"}), 503


@bp.post("/admin/invitations/<invitation_id>/extend")
@require_auth("manage:all_tenants")
def extend_onboarding_invitation(invitation_id: str):
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or type(payload.get("days")) is not int:
        return jsonify({"error": "invalid_expiry"}), 400
    days = payload["days"]
    if days < 1 or days > 30:
        return jsonify({"error": "invalid_expiry"}), 400

    actor = _principal()
    now = _now()
    expires_at = now + timedelta(days=days)
    try:
        with _session_factory()() as session:
            with session.begin():
                invitation = session.query(OrganizationInvitation).filter_by(
                    id=invitation_id,
                    invitation_type="onboarding_admin",
                ).with_for_update().first()
                if invitation is None:
                    return jsonify({"error": "invitation_not_found"}), 404
                current_expiry = invitation.expires_at
                if current_expiry.tzinfo is None:
                    current_expiry = current_expiry.replace(tzinfo=timezone.utc)
                if invitation.status != "pending" or current_expiry <= now:
                    return jsonify({"error": "invitation_not_extendable"}), 409
                if expires_at <= current_expiry:
                    return jsonify({"error": "expiry_must_be_extended"}), 400
                invitation.expires_at = expires_at
                _event(
                    session,
                    tenant_id=invitation.tenant_id,
                    organization_id=invitation.organization_id,
                    event_type="invitation_expiry_extended",
                    idempotency_key=(
                        f"onboarding-invitation-expiry:{invitation.id}:"
                        f"{expires_at.isoformat()}"
                    ),
                    actor_user_id=_user_id(actor),
                    details={"expires_at": expires_at.isoformat()},
                    visibility="internal",
                )
        return jsonify({
            "invitation_id": invitation_id,
            "expires_at": expires_at.isoformat(),
        }), 200
    except SQLAlchemyError:
        logger.exception("Onboarding invitation expiry extension failed (invitation_id=%s).", invitation_id)
        return jsonify({"error": "invitation_extend_unavailable"}), 503


@bp.get("/admin/summary")
@require_auth("manage:all_tenants")
def onboarding_admin_summary():
    with _session_factory()() as session:
        applications = session.query(OnboardingSubmission)
        methods = {
            method: applications.filter_by(onboarding_method=method).count()
            for method in sorted(METHODS)
        }
        statuses = {
            status: applications.filter_by(application_status=status).count()
            for status in (
                "DRAFT",
                "INVITED",
                "IN_PROGRESS",
                "SUBMITTED",
                "UNDER_REVIEW",
                "ACTION_REQUIRED",
                "APPROVED",
                "PROVISIONING",
                "ACTIVE",
                "REJECTED",
                "PROVISIONING_FAILED",
                "EXPIRED",
                "WITHDRAWN",
            )
        }
        provisioning = {
            status: session.query(OnboardingProvisioningJob).filter_by(status=status).count()
            for status in ("queued", "processing", "completed", "failed")
        }
        return jsonify({
            "total_applications": applications.count(),
            "by_method": methods,
            "by_status": statuses,
            "provisioning": provisioning,
            "assisted_cases_open": session.query(AssistedOnboardingCase).filter(
                AssistedOnboardingCase.status.in_(("open", "awaiting_administrator", "in_progress"))
            ).count(),
            "active_organizations": session.query(Organization).filter_by(status="active").count(),
        }), 200


@bp.get("/admin/applications")
@require_auth("manage:all_tenants")
def onboarding_admin_applications():
    try:
        limit = min(100, max(1, int(request.args.get("limit", "50"))))
        offset = max(0, int(request.args.get("offset", "0")))
    except ValueError:
        return jsonify({"error": "invalid_pagination"}), 400
    method = str(request.args.get("method") or "").strip().upper()
    status = str(request.args.get("status") or "").strip().upper()
    if method and method not in METHODS:
        return jsonify({"error": "invalid_method"}), 400
    with _session_factory()() as session:
        query = session.query(OnboardingSubmission, Organization).join(
            Organization,
            (Organization.id == OnboardingSubmission.organization_id)
            & (Organization.tenant_id == OnboardingSubmission.tenant_id),
        )
        if method:
            query = query.filter(OnboardingSubmission.onboarding_method == method)
        if request.args.get("scope") == "staff_assisted":
            tenant_id = _tenant_id(_principal())
            if not tenant_id or method != "ASSISTED":
                return jsonify({"error": "application_list_unavailable"}), 403
            query = query.filter(OnboardingSubmission.tenant_id == tenant_id)
        if status:
            query = query.filter(OnboardingSubmission.application_status == status)
        total = query.count()
        rows = query.order_by(OnboardingSubmission.created_at.desc()).offset(offset).limit(limit).all()
        requests_by_submission: dict[tuple[str, str], list[dict[str, Any]]] = {}
        submission_ids = [submission.id for submission, _organization in rows]
        if submission_ids:
            requests = session.query(OnboardingInformationRequest).filter(
                OnboardingInformationRequest.submission_id.in_(submission_ids),
            ).order_by(
                OnboardingInformationRequest.requested_at.asc(),
                OnboardingInformationRequest.id.asc(),
            ).all()
            for item in requests:
                requests_by_submission.setdefault((item.tenant_id, item.submission_id), []).append(
                    _serialize_information_request(item)
                )
        return jsonify({
            "items": [{
                "application_reference": submission.application_reference,
                "tenant_id": submission.tenant_id,
                "organization_id": organization.id,
                "organization_name": organization.name,
                "assisted_case_id": submission.assisted_case_id,
                "method": submission.onboarding_method,
                "status": submission.application_status,
                "legacy_status": submission.status,
                "provisioning_status": submission.provisioning_status,
                "submitted_at": submission.submitted_at.isoformat() if submission.submitted_at else None,
                "created_at": submission.created_at.isoformat(),
                "information_requests": requests_by_submission.get(
                    (submission.tenant_id, submission.id),
                    [],
                ),
            } for submission, organization in rows],
            "total": total,
            "limit": limit,
            "offset": offset,
        }), 200


@bp.get("/admin/assisted-access")
@require_auth("manage:all_tenants")
def get_assisted_admin_access():
    if not _tenant_id(_principal()):
        return jsonify({"error": "assisted_operations_unavailable"}), 403
    return jsonify({"allowed": True}), 200


@bp.get("/admin/applications/<application_reference>")
@require_auth("manage:all_tenants")
def get_assisted_admin_application(application_reference: str):
    """Canonical assisted application detail; do not expose uploaded file contents."""
    from pesaguard_backend_pipeline.app_4_advanced_features import _ONBOARDING_DOCUMENT_TYPES

    tenant_id = _tenant_id(_principal())
    if not tenant_id:
        return jsonify({"error": "application_not_found"}), 404
    with _session_factory()() as session:
        row = session.query(OnboardingSubmission, Organization).join(
            Organization,
            (Organization.id == OnboardingSubmission.organization_id)
            & (Organization.tenant_id == OnboardingSubmission.tenant_id),
        ).filter(
            OnboardingSubmission.application_reference == application_reference,
            OnboardingSubmission.onboarding_method == "ASSISTED",
            OnboardingSubmission.tenant_id == tenant_id,
        ).one_or_none()
        if row is None:
            return jsonify({"error": "application_not_found"}), 404
        submission, organization = row
        requests = session.query(OnboardingInformationRequest).filter_by(
            tenant_id=submission.tenant_id,
            submission_id=submission.id,
        ).order_by(
            OnboardingInformationRequest.requested_at.asc(),
            OnboardingInformationRequest.id.asc(),
        ).all()
        evidence = _current_further_verification_evidence(session, submission)
        owner = session.query(UserAccount).filter_by(
            tenant_id=tenant_id, id=submission.requested_by_user_id,
        ).first()
        attrs = owner.attributes if owner and isinstance(owner.attributes, dict) else {}
        verification = attrs.get("organization_verification")
        base_review = None
        latest = _latest_organization_application(session, organization.id)
        if (
            isinstance(verification, dict)
            and verification.get("status") == "review_required"
            and isinstance(verification.get("job_id"), str) and verification["job_id"]
            and organization.owner_user_id == submission.requested_by_user_id
            and latest is not None and latest.id == submission.id
            and submission.application_status in {"SUBMITTED", "UNDER_REVIEW", "ACTION_REQUIRED", "APPROVED"}
        ):
            base_review = {"job_id": verification["job_id"], "status": "review_required"}
        staff_case = _assisted_case_for_submission(session, submission)
        accepted_owner = _accepted_assisted_owner(
            session, submission, staff_case, organization, include_terminal=True,
        )
        supplemental = _latest_further_verification_request(session, submission) if accepted_owner else None
        return jsonify({"application": {
            "application_reference": submission.application_reference,
            "assisted_case_id": submission.assisted_case_id,
            "organization_id": organization.id,
            "organization_name": organization.name,
            "method": submission.onboarding_method,
            "status": submission.application_status,
            "current_step": submission.current_step,
            "organization_verification_status": submission.organization_verification_status,
            "provisioning_status": submission.provisioning_status,
            "submitted_at": submission.submitted_at.isoformat() if submission.submitted_at else None,
            "created_at": submission.created_at.isoformat(),
            "supplemental_evidence_types": sorted(_ONBOARDING_DOCUMENT_TYPES) if (
                accepted_owner and staff_case.status not in _ASSISTED_TERMINAL_CASE_STATES
            ) else [],
            "supplemental_verification": {
                "id": supplemental.id, "status": supplemental.status,
                "requirements": supplemental.requirements, "customer_message": supplemental.customer_message,
                "submitted_at": _utc_isoformat(supplemental.submitted_at) if supplemental.submitted_at else None,
            } if supplemental else None,
            "organization_verification_review": base_review,
            "evidence_documents": [{
                "id": document.id,
                "document_type": document.document_type,
                "file_name": document.file_name,
                "version": document.version,
                "uploaded_at": document.uploaded_at.isoformat(),
                "verification_status": document.verification_status,
                "rejection_reason": document.rejection_reason,
            } for document in evidence if document.organization_id == organization.id],
            "information_requests": [_serialize_information_request(item) for item in requests],
        }}), 200


@bp.post("/admin/applications/<application_reference>/review")
@require_auth("manage:all_tenants")
def review_onboarding_application(application_reference: str):
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "invalid_review"}), 400
    decision = payload.get("decision")
    reason = str(payload.get("reason") or "").strip()
    category = str(payload.get("category") or "not_specified").strip()
    internal_reason = str(payload.get("internal_reason") or "").strip() or None
    reapplication_allowed = bool(payload.get("reapplication_allowed", False))
    appeal_allowed = bool(payload.get("appeal_allowed", False))
    appeal_deadline = payload.get("appeal_deadline")
    evidence_required = payload.get("evidence_required")
    if evidence_required is None:
        evidence_required = []
    if not isinstance(evidence_required, list) or len(evidence_required) > 20:
        return jsonify({"error": "invalid_review"}), 400
    evidence_required = [
        str(item).strip() for item in evidence_required
        if isinstance(item, str) and str(item).strip() and len(str(item).strip()) <= 128
    ]
    raw_information_requests = payload.get("information_requests", [])
    if not isinstance(raw_information_requests, list) or len(raw_information_requests) > 20:
        return jsonify({"error": "invalid_information_requests"}), 400
    information_requests: list[dict[str, Any]] = []
    for item in raw_information_requests:
        if not isinstance(item, dict):
            return jsonify({"error": "invalid_information_requests"}), 400
        section = item.get("section")
        requested_information = item.get("requested_information")
        responsible_party = item.get("responsible_party", "applicant")
        due_at_value = item.get("due_at")
        if (
            section not in INFORMATION_REQUEST_SECTIONS
            or not isinstance(requested_information, str)
            or not requested_information.strip()
            or len(requested_information.strip()) > 2000
            or responsible_party not in {"applicant", "representative", "business"}
        ):
            return jsonify({"error": "invalid_information_requests"}), 400
        due_at = None
        if due_at_value is not None:
            if not isinstance(due_at_value, str):
                return jsonify({"error": "invalid_information_requests"}), 400
            try:
                due_at = datetime.fromisoformat(due_at_value.replace("Z", "+00:00"))
            except ValueError:
                return jsonify({"error": "invalid_information_requests"}), 400
            if due_at.tzinfo is None or due_at <= _now():
                return jsonify({"error": "invalid_information_requests"}), 400
            due_at = due_at.astimezone(timezone.utc)
        information_requests.append({
            "section": section,
            "requested_information": requested_information.strip(),
            "responsible_party": responsible_party,
            "due_at": due_at,
        })
    if (decision == "request_information") != bool(information_requests):
        return jsonify({"error": "information_requests_required"}), 400
    allowed_categories = {
        "not_specified", "invalid_organization", "incomplete_documentation",
        "failed_verification", "unauthorized_representative",
        "duplicate_application", "security_compliance", "eligibility", "other",
    }
    if decision not in {"approve", "reject", "request_information", "request_verification", "start_review"} or not reason or len(reason) > 1000:
        return jsonify({"error": "invalid_review"}), 400
    if category not in allowed_categories or len(internal_reason or "") > 4000:
        return jsonify({"error": "invalid_review"}), 400
    deadline = None
    if appeal_deadline:
        try:
            deadline = datetime.fromisoformat(str(appeal_deadline).replace("Z", "+00:00"))
            if deadline.tzinfo is None:
                deadline = deadline.replace(tzinfo=timezone.utc)
        except ValueError:
            return jsonify({"error": "invalid_appeal_deadline"}), 400
    actor = _principal()
    actor_id = _user_id(actor)
    try:
        with _session_factory()() as session:
            with session.begin():
                query = session.query(OnboardingSubmission).filter_by(
                    application_reference=application_reference,
                )
                if request.args.get("method") == "ASSISTED":
                    tenant_id = _tenant_id(actor)
                    if not tenant_id:
                        return jsonify({"error": "application_not_found"}), 404
                    query = query.filter_by(tenant_id=tenant_id, onboarding_method="ASSISTED")
                submission = query.with_for_update().first()
                if submission is None:
                    return jsonify({"error": "application_not_found"}), 404
                allowed_states = (
                    {"SUBMITTED", "UNDER_REVIEW", "ACTION_REQUIRED"}
                    if decision != "start_review"
                    else {"SUBMITTED"}
                )
                current = _latest_organization_application(session, submission.organization_id)
                if (
                    current is None or current.id != submission.id
                    or submission.application_status not in allowed_states
                    or (submission.status in {"queued", "queue_failed"} and submission.queue_job_id is None)
                ):
                    return jsonify({"error": "application_not_reviewable"}), 409
                if decision == "approve":
                    further = _latest_further_verification_request(session, submission)
                    if further is not None and further.status != "SATISFIED":
                        return jsonify({"error": "further_verification_pending"}), 409
                assisted_case = None
                if submission.onboarding_method == "ASSISTED":
                    if not submission.assisted_case_id:
                        return jsonify({"error": "assisted_case_unavailable"}), 409
                    assisted_case = session.query(AssistedOnboardingCase).filter_by(
                        id=submission.assisted_case_id,
                        tenant_id=submission.tenant_id,
                        organization_id=submission.organization_id,
                    ).with_for_update().first()
                    if assisted_case is None or assisted_case.status in _ASSISTED_TERMINAL_CASE_STATES:
                        return jsonify({"error": "assisted_case_unavailable"}), 409
                    if actor_id in _assisted_case_preparers(session, assisted_case):
                        _record_assisted_case_audit(
                            session,
                            case=assisted_case,
                            actor_user_id=actor_id,
                            event_type="assisted_review_separation_blocked",
                            event_id=f"{submission.id}:{uuid.uuid4().hex}",
                            details={
                                "application_reference": submission.application_reference,
                                "decision": decision,
                            },
                            now=_now(),
                        )
                        return jsonify({"error": "reviewer_separation_of_duties"}), 409
                organization = session.query(Organization).filter_by(
                    id=submission.organization_id,
                    tenant_id=submission.tenant_id,
                ).with_for_update().first()
                workflow = session.query(OrganizationApproval).filter_by(
                    id=submission.activation_workflow_id,
                    tenant_id=submission.tenant_id,
                    organization_id=submission.organization_id,
                ).with_for_update().first()
                if organization is None or workflow is None:
                    return jsonify({"error": "application_not_found"}), 404
                if assisted_case is not None and organization.owner_user_id != submission.requested_by_user_id:
                    return jsonify({"error": "assisted_application_owner_unconfirmed"}), 409
                if assisted_case is not None and request.args.get("method") == "ASSISTED" and decision == "request_verification":
                    from pesaguard_backend_pipeline.app_4_advanced_features import _ONBOARDING_DOCUMENT_TYPES

                    if not _accepted_assisted_owner(session, submission, assisted_case, organization):
                        return jsonify({"error": "assisted_application_owner_unconfirmed"}), 409
                    if not evidence_required or any(item not in _ONBOARDING_DOCUMENT_TYPES for item in evidence_required):
                        return jsonify({"error": "invalid_verification_requirements"}), 400
                    pending = _latest_further_verification_request(session, submission, lock=True)
                    if pending is not None and pending.status in {"REQUESTED", "SUBMITTED", "UNDER_REVIEW"}:
                        return jsonify({"error": "further_verification_already_open"}), 409
                    evidence_required = list(dict.fromkeys(evidence_required))
                old_status = submission.application_status
                if decision == "start_review":
                    new_status = "UNDER_REVIEW"
                    legacy_status = "submitted"
                elif decision == "approve":
                    new_status = "APPROVED"
                    legacy_status = "approved"
                elif decision == "reject":
                    new_status = "REJECTED"
                    legacy_status = "rejected"
                elif decision == "request_verification":
                    new_status = "ACTION_REQUIRED"
                    legacy_status = "needs_information"
                    submission.organization_verification_status = "ACTION_REQUIRED"
                else:
                    new_status = "ACTION_REQUIRED"
                    legacy_status = "needs_information"
                submission.application_status = new_status
                submission.review_status = {
                    "UNDER_REVIEW": "under_review",
                    "APPROVED": "approved",
                    "REJECTED": "rejected",
                    "ACTION_REQUIRED": "action_required",
                }[new_status]
                submission.assigned_reviewer_id = actor_id
                submission.status = legacy_status
                submission.updated_at = _now()
                sync_assisted_case_stage(session, submission, case=assisted_case)
                workflow.status = legacy_status
                workflow.approver_id = actor_id
                workflow.reason = reason
                workflow.reviewed_at = _now()
                decision_record = OnboardingApplicationDecision(
                    id=f"onboard_decision_{uuid.uuid4().hex[:20]}",
                    tenant_id=submission.tenant_id,
                    organization_id=organization.id,
                    submission_id=submission.id,
                    decision=decision,
                    category=category,
                    customer_reason=reason,
                    internal_reason=internal_reason,
                    reviewer_id=actor_id,
                    reapplication_allowed=reapplication_allowed,
                    appeal_allowed=appeal_allowed,
                    appeal_deadline=deadline,
                    decided_at=_now(),
                )
                session.add(decision_record)
                created_information_requests: list[OnboardingInformationRequest] = []
                for request_data in information_requests:
                    information_request = OnboardingInformationRequest(
                        id=f"onboard_info_request_{uuid.uuid4().hex[:20]}",
                        tenant_id=submission.tenant_id,
                        organization_id=organization.id,
                        submission_id=submission.id,
                        decision_id=decision_record.id,
                        requested_by_user_id=actor_id,
                        section=request_data["section"],
                        responsible_party=request_data["responsible_party"],
                        encrypted_request=encrypt_value({
                            "requested_information": request_data["requested_information"],
                        }),
                        status="open",
                        due_at=request_data["due_at"],
                        requested_at=_now(),
                    )
                    session.add(information_request)
                    created_information_requests.append(information_request)
                if decision == "request_verification":
                    session.add(OnboardingVerificationRequest(
                        id=f"onboard_verification_{uuid.uuid4().hex[:20]}",
                        tenant_id=submission.tenant_id,
                        organization_id=organization.id,
                        submission_id=submission.id,
                        decision_id=decision_record.id,
                        requester_user_id=actor_id,
                        status="REQUESTED",
                        requirements=evidence_required,
                        customer_message=reason,
                        requested_at=_now(),
                    ))
                review_key = (
                    f"application-review:{submission.id}:{decision}:"
                    f"{hashlib.sha256(reason.encode('utf-8')).hexdigest()[:16]}"
                )
                _event(
                    session,
                    tenant_id=submission.tenant_id,
                    organization_id=organization.id,
                    submission_id=submission.id,
                    event_type=f"application_{decision}",
                    idempotency_key=review_key,
                    actor_user_id=actor_id,
                    from_status=old_status,
                    to_status=new_status,
                    visibility="customer",
                    details={
                        "reason": reason,
                        "information_request_ids": [
                            item.id for item in created_information_requests
                        ],
                    },
                )
                _notify(
                    session,
                    tenant_id=submission.tenant_id,
                    user_id=submission.requested_by_user_id,
                    organization_id=organization.id,
                    notification_type=f"application_{decision}",
                    title={
                        "start_review": "Your application is under review",
                        "approve": "Application approved",
                        "reject": "Application not approved",
                        "request_information": "More information is needed",
                        "request_verification": "Further verification is needed",
                    }[decision],
                    message=reason,
                    href="/onboarding/status",
                    idempotency_key=review_key,
                )
                if decision == "request_information" and submission.assisted_case_id:
                    case = session.query(AssistedOnboardingCase).filter_by(
                        id=submission.assisted_case_id,
                        tenant_id=submission.tenant_id,
                        organization_id=organization.id,
                    ).first()
                    if case and case.assigned_to_user_id:
                        _notify(
                            session,
                            tenant_id=submission.tenant_id,
                            user_id=case.assigned_to_user_id,
                            organization_id=organization.id,
                            notification_type="assisted_application_information_requested",
                            title="Applicant information is needed",
                            message="A reviewer requested application updates. Check the applicant portal and follow up.",
                            href=f"/assisted-onboarding?case={case.id}",
                            idempotency_key=f"{review_key}:representative",
                        )
                if decision == "approve":
                    if submission.organization_verification_status in {"VERIFIED", "NOT_REQUIRED"}:
                        submission.provisioning_status = "PROVISIONING"
                        if not _activate_workspace(session, submission, actor_id):
                            submission.provisioning_status = "NOT_STARTED"
                    else:
                        submission.provisioning_status = "NOT_STARTED"
                elif decision == "reject":
                    organization.status = "rejected"
                    memberships = session.query(OrganizationMembership).filter_by(
                        tenant_id=submission.tenant_id,
                        organization_id=organization.id,
                    ).all()
                    for membership in memberships:
                        membership.active = False
                        try:
                            AuthRBAC.revoke_user_access(
                                membership.user_id,
                                submission.tenant_id,
                                reason="application rejected",
                            )
                        except Exception:
                            logger.exception(
                                "Failed to revoke operational access after application rejection "
                                "(submission_id=%s, user_id=%s).",
                                submission.id,
                                membership.user_id,
                            )
                    session.add(TenantLifecycleEvent(
                        id=f"tenant_lifecycle_{uuid.uuid4().hex[:20]}",
                        tenant_id=submission.tenant_id,
                        organization_id=organization.id,
                        submission_id=submission.id,
                        event_type="rejected",
                        reason=reason,
                        actor_user_id=actor_id,
                        created_at=_now(),
                    ))
                # Staff-only requests keep their in-app staff workflow without
                # telling the applicant that a private action is theirs to complete.
                applicant_action = decision != "request_information" or any(
                    item["responsible_party"] != "representative" for item in information_requests
                )
                # A synchronous activation already queued a more useful email.
                activated_in_this_review = decision == "approve" and submission.application_status == "ACTIVE"
                if applicant_action and not activated_in_this_review:
                    email_event = {
                        "start_review": "application_under_review",
                        "approve": "application_approved",
                        "reject": "application_rejected",
                        "request_information": "application_action_required",
                        "request_verification": "application_further_verification_required",
                    }[decision]
                    # The same reviewer action in one submission cycle should
                    # not email twice even if ACTION_REQUIRED is still reviewable.
                    cycle = hashlib.sha256(submission.idempotency_key.encode("utf-8")).hexdigest()[:16]
                    enqueue_onboarding_event_email(
                        session,
                        tenant_id=submission.tenant_id,
                        user_id=submission.requested_by_user_id,
                        organization_id=organization.id,
                        application_reference=submission.application_reference,
                        event_type=email_event,
                        event_key=f"{review_key}:{cycle}",
                    )
                return jsonify({
                    "application_reference": submission.application_reference,
                    "status": submission.application_status,
                    "provisioning_status": submission.provisioning_status,
                }), 200
    except SQLAlchemyError:
        logger.exception("Onboarding application review failed (application_reference=%s).", application_reference)
        return jsonify({"error": "application_review_unavailable"}), 503


@bp.post("/admin/information-requests/<request_id>/resolve")
@require_auth("manage:all_tenants")
def resolve_onboarding_information_request(request_id: str):
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or set(payload) != {"resolution"} or payload.get("resolution") != "resolved":
        return jsonify({"error": "invalid_information_request_resolution"}), 400
    actor_id = _user_id(_principal())
    try:
        with _session_factory()() as session:
            with session.begin():
                query = session.query(OnboardingInformationRequest).filter_by(id=request_id)
                if request.args.get("method") == "ASSISTED":
                    tenant_id = _tenant_id(_principal())
                    application_reference = request.args.get("application_reference")
                    submission = session.query(OnboardingSubmission).filter_by(
                        tenant_id=tenant_id, application_reference=application_reference,
                        onboarding_method="ASSISTED",
                    ).with_for_update().first() if tenant_id and application_reference else None
                    if submission is None:
                        return jsonify({"error": "information_request_not_found"}), 404
                    latest = _latest_organization_application(session, submission.organization_id)
                    if latest is None or latest.id != submission.id or submission.application_status not in {
                        "SUBMITTED", "UNDER_REVIEW", "ACTION_REQUIRED",
                    }:
                        return jsonify({"error": "information_request_not_reviewable"}), 409
                    query = query.filter_by(
                        tenant_id=submission.tenant_id, organization_id=submission.organization_id,
                        submission_id=submission.id,
                    )
                information_request = query.with_for_update().first()
                if information_request is None:
                    return jsonify({"error": "information_request_not_found"}), 404
                if information_request.status != "responded":
                    return jsonify({"error": "information_request_not_responded"}), 409
                information_request.status = "resolved"
                information_request.resolved_by_user_id = actor_id
                information_request.resolved_at = _now()
                _event(
                    session,
                    tenant_id=information_request.tenant_id,
                    organization_id=information_request.organization_id,
                    submission_id=information_request.submission_id,
                    event_type="application_information_request_resolved",
                    idempotency_key=f"application-information-request-resolved:{request_id}",
                    actor_user_id=actor_id,
                    from_status="responded",
                    to_status="resolved",
                    visibility="customer",
                    details={"information_request_id": request_id},
                )
                submission = session.query(OnboardingSubmission).filter_by(
                    id=information_request.submission_id,
                    tenant_id=information_request.tenant_id,
                    organization_id=information_request.organization_id,
                ).first()
                if submission is not None:
                    _notify(
                        session,
                        tenant_id=submission.tenant_id,
                        user_id=submission.requested_by_user_id,
                        organization_id=submission.organization_id,
                        notification_type="application_information_request_resolved",
                        title="Information request reviewed",
                        message="The review team reviewed your response.",
                        href="/onboarding/status",
                        idempotency_key=f"information-request-resolved-notification:{request_id}",
                    )
                return jsonify({
                    "information_request": _serialize_information_request(information_request),
                }), 200
    except SQLAlchemyError:
        logger.exception("Onboarding information request resolution failed (request_id=%s).", request_id)
        return jsonify({"error": "information_request_resolution_unavailable"}), 503


@bp.get("/assisted-case")
@require_auth()
def get_authenticated_assisted_case():
    actor = _principal()
    tenant_id = _tenant_id(actor)
    user_id = _user_id(actor)
    if not tenant_id or not user_id:
        return jsonify({"error": "assisted_case_unavailable"}), 403
    with _session_factory()() as session:
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).first()
        if account is None:
            return jsonify({"error": "assisted_case_unavailable"}), 403
        attributes = dict(account.attributes or {})
        case_id = str(attributes.get("assisted_case_id") or "").strip()
        organization_id = str(attributes.get("organization_id") or "").strip()
        invitation_id = str(attributes.get("invitation_id") or "").strip()
        if not case_id:
            invitation = session.query(OrganizationInvitation).filter_by(
                tenant_id=tenant_id,
                accepted_by_user_id=user_id,
                invitation_type="onboarding_admin",
                status="accepted",
            ).order_by(OrganizationInvitation.accepted_at.desc()).first()
            if invitation is not None:
                case_id = str(invitation.assisted_case_id or "").strip()
                organization_id = str(invitation.organization_id or "").strip()
                invitation_id = invitation.id
        if not case_id:
            return jsonify({"error": "assisted_case_not_found"}), 404
        case = session.query(AssistedOnboardingCase).filter_by(
            id=case_id,
            tenant_id=tenant_id,
            organization_id=organization_id or None,
        ).first()
        if case is None:
            case = session.query(AssistedOnboardingCase).filter_by(
                id=case_id,
                tenant_id=tenant_id,
            ).with_for_update().first()
        if case is None:
            return jsonify({"error": "assisted_case_not_found"}), 404
        membership = session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id,
            organization_id=case.organization_id,
            user_id=user_id,
        ).first()
        is_authorized_owner = bool(
            case.organization_id
            and membership is not None
            and membership.active
            and membership.role == "owner"
        )
        if not is_authorized_owner:
            invitation = session.query(OrganizationInvitation).filter_by(
                id=invitation_id or case.invitation_id or "",
                tenant_id=tenant_id,
                organization_id=case.organization_id,
                accepted_by_user_id=user_id,
                invitation_type="onboarding_admin",
                status="accepted",
            ).first()
            if invitation is None:
                return jsonify({"error": "assisted_case_forbidden"}), 403
        organization = session.query(Organization).filter_by(
            id=case.organization_id,
            tenant_id=tenant_id,
        ).first()
        submission = _latest_organization_application(session, case.organization_id) if organization else None
        if submission is not None and (
            submission.assisted_case_id != case.id or submission.requested_by_user_id != user_id
        ):
            submission = None
        case_payload = _serialize_case(case, include_details=True)
        details = case_payload.get("details", {})
        if not isinstance(details, dict):
            return jsonify({"error": "assisted_case_unavailable"}), 503
        customer_detail_keys = {
            "administrator_email",
            "administrator_name",
            "administrator_phone",
            "administrator_title",
            "assistance",
            "country",
            "county",
            "description",
            "estimated_transaction_volume",
            "full_name",
            "job_title",
            "organization_name",
            "organization_size",
            "organization_type",
            "phone",
            "preferred_contact_method",
            "preferred_contact_time",
            "registration_number",
            "request_reference",
            "website",
            "work_email",
        }
        customer_details = {
            key: value
            for key, value in details.items()
            if key in customer_detail_keys
        }
        assigned_representative = (
            _assisted_representative_display_name(
                session,
                tenant_id,
                case.assigned_to_user_id,
            )
            if case.assigned_to_user_id
            else None
        )
        customer_sessions = []
        sessions = session.query(AssistedOnboardingSession).filter_by(
            tenant_id=tenant_id,
            case_id=case.id,
        ).order_by(
            AssistedOnboardingSession.starts_at.desc(),
            AssistedOnboardingSession.id.desc(),
        ).limit(100).all()
        try:
            for item in sessions:
                session_details = json.loads(decrypt_value(item.encrypted_details))
                if not isinstance(session_details, dict):
                    raise ValueError("Invalid assisted session details.")
                customer_sessions.append({
                    "id": item.id,
                    "starts_at": _utc_isoformat(item.starts_at),
                    "ends_at": _utc_isoformat(item.ends_at),
                    "time_zone": item.time_zone,
                    "session_type": item.session_type,
                    "status": item.status,
                    "location_or_link": session_details.get("location_or_link"),
                    "agenda": session_details.get("agenda"),
                    "representative_name": _assisted_representative_display_name(
                        session,
                        tenant_id,
                        item.representative_user_id,
                    ),
                })
        except (ValueError, TypeError, json.JSONDecodeError):
            logger.exception("Assisted customer session details unavailable (case_id=%s).", case.id)
            return jsonify({"error": "assisted_case_unavailable"}), 503
        payload = {
            "status": case.status,
            "created_at": case.created_at.isoformat(),
            "updated_at": case.updated_at.isoformat(),
            "details": customer_details,
            "assigned_representative": (
                {"name": assigned_representative}
                if assigned_representative
                else None
            ),
            "sessions": customer_sessions,
            "organization": {
                "id": organization.id,
                "name": organization.name,
                "status": organization.status,
                "onboarding_method": organization.onboarding_method,
            } if organization else None,
            "application": {
                "reference": submission.application_reference,
                "status": submission.application_status,
                "provisioning_status": submission.provisioning_status,
            } if submission else None,
        }
        return jsonify({"case": payload}), 200


@bp.get("/admin/assisted-cases")
@require_auth("manage:all_tenants")
def list_assisted_onboarding_cases():
    status = str(request.args.get("status") or "").strip()
    try:
        limit = min(100, max(1, int(request.args.get("limit", "100"))))
        offset = max(0, min(100_000, int(request.args.get("offset", "0"))))
    except ValueError:
        return jsonify({"error": "invalid_pagination"}), 400
    tenant_id = _tenant_id(_principal())
    if not tenant_id:
        return jsonify({"error": "case_list_unavailable"}), 403
    with _session_factory()() as session:
        query = session.query(AssistedOnboardingCase).filter_by(tenant_id=tenant_id)
        if status:
            query = query.filter_by(status=status)
        cases = query.order_by(
            AssistedOnboardingCase.created_at.desc(), AssistedOnboardingCase.id.desc(),
        ).offset(offset).limit(limit).all()
        total = query.count()
        status_counts = {
            case_status: count
            for case_status, count in session.query(
                AssistedOnboardingCase.status,
                func.count(AssistedOnboardingCase.id),
            ).filter(
                AssistedOnboardingCase.tenant_id == tenant_id,
            ).group_by(AssistedOnboardingCase.status).all()
        }
        invitation_ids = [case.invitation_id for case in cases if case.invitation_id]
        invitation_statuses = {
            invitation.id: invitation.status
            for invitation in session.query(OrganizationInvitation).filter(
                OrganizationInvitation.id.in_(invitation_ids),
                OrganizationInvitation.tenant_id == tenant_id,
            ).all()
        } if invitation_ids else {}
        try:
            items = []
            for case in cases:
                item = _serialize_case(case, include_details=True)
                item["invitation_status"] = invitation_statuses.get(case.invitation_id)
                items.append(item)
        except (ValueError, TypeError, json.JSONDecodeError):
            return jsonify({"error": "case_data_unavailable"}), 500
        return jsonify({
            "items": items, "total": total, "status_counts": status_counts,
            "offset": offset, "limit": limit,
        }), 200


@bp.get("/admin/assisted-cases/<case_id>")
@require_auth("manage:all_tenants")
def get_admin_assisted_onboarding_case(case_id: str):
    tenant_id = _tenant_id(_principal())
    if not tenant_id:
        return jsonify({"error": "case_not_found"}), 404
    with _session_factory()() as session:
        case = session.query(AssistedOnboardingCase).filter_by(
            tenant_id=tenant_id,
            id=case_id,
        ).one_or_none()
        if case is None:
            return jsonify({"error": "case_not_found"}), 404
        try:
            item = _serialize_case(case, include_details=True)
        except (ValueError, TypeError, json.JSONDecodeError):
            return jsonify({"error": "case_data_unavailable"}), 503
        invitation = session.query(OrganizationInvitation).filter_by(
            tenant_id=tenant_id,
            organization_id=case.organization_id,
            id=case.invitation_id,
            invitation_type="onboarding_admin",
        ).one_or_none() if case.invitation_id else None
        item["invitation_status"] = invitation.status if invitation else None
        application = session.query(OnboardingSubmission).filter_by(
            tenant_id=tenant_id,
            organization_id=case.organization_id,
            onboarding_method="ASSISTED",
            assisted_case_id=case.id,
        ).order_by(OnboardingSubmission.created_at.desc(), OnboardingSubmission.id.desc()).first()
        item["application_reference"] = application.application_reference if application else None
        return jsonify({"case": item}), 200


@bp.get("/representative/assisted-cases")
@require_auth()
def list_assigned_assisted_onboarding_cases():
    actor = _principal()
    tenant_id = _tenant_id(actor)
    user_id = _user_id(actor)
    if not tenant_id or not user_id:
        return jsonify({"error": "assigned_cases_unavailable"}), 403
    try:
        limit = int(request.args.get("limit", "50"))
        offset = int(request.args.get("offset", "0"))
    except ValueError:
        return jsonify({"error": "invalid_pagination"}), 400
    if not 1 <= limit <= 100 or not 0 <= offset <= 100_000:
        return jsonify({"error": "invalid_pagination"}), 400
    with _session_factory()() as session:
        representative = _assisted_representative_account(session, tenant_id, user_id)
        if representative is None:
            return jsonify({"error": "representative_unavailable"}), 403
        query = session.query(AssistedOnboardingCase).filter_by(
            tenant_id=tenant_id,
            assigned_to_user_id=user_id,
        )
        staff_roles = {
            role.strip().lower().replace("_", "-")
            for role in representative.roles if isinstance(role, str)
        }
        # Generic operator is also used for new applicants. Only a current
        # assignment can establish an operator's place in this staff console.
        workspace_access = bool(
            staff_roles.intersection({"operations", "platform-admin"})
            or query.filter(AssistedOnboardingCase.status.notin_(_ASSISTED_TERMINAL_CASE_STATES)).first()
        )
        if not workspace_access:
            return jsonify({
                "representative_workspace_access": False, "items": [], "total": 0,
                "status_counts": {}, "limit": limit, "offset": offset,
            }), 200
        total = query.count()
        cases = query.order_by(
            AssistedOnboardingCase.updated_at.desc(),
            AssistedOnboardingCase.id.desc(),
        ).offset(offset).limit(limit).all()
        status_counts = {
            case_status: count
            for case_status, count in session.query(
                AssistedOnboardingCase.status,
                func.count(AssistedOnboardingCase.id),
            ).filter_by(
                tenant_id=tenant_id,
                assigned_to_user_id=user_id,
            ).group_by(AssistedOnboardingCase.status).all()
        }
        try:
            items = [_serialize_case(case, include_details=True) for case in cases]
        except (ValueError, TypeError, json.JSONDecodeError):
            logger.exception(
                "Assigned assisted case details could not be loaded (user_id=%s).",
                user_id,
            )
            return jsonify({"error": "assigned_cases_unavailable"}), 503
        return jsonify({
            "representative_workspace_access": True,
            "items": items,
            "total": total,
            "status_counts": status_counts,
            "limit": limit,
            "offset": offset,
        }), 200


@bp.get("/admin/assisted-representatives")
@require_auth("manage:all_tenants")
def list_assisted_onboarding_representatives():
    tenant_id = _tenant_id(_principal())
    if not tenant_id:
        return jsonify({"error": "representatives_unavailable"}), 403
    with _session_factory()() as session:
        workload = {
            user_id: count
            for user_id, count in session.query(
                AssistedOnboardingCase.assigned_to_user_id,
                func.count(AssistedOnboardingCase.id),
            ).filter(
                AssistedOnboardingCase.tenant_id == tenant_id,
                AssistedOnboardingCase.assigned_to_user_id.is_not(None),
                AssistedOnboardingCase.status.notin_({"active", "closed", "cancelled", "rejected", "withdrawn"}),
            ).group_by(AssistedOnboardingCase.assigned_to_user_id).all()
        }
        representatives = []
        for account in session.query(UserAccount).filter_by(
            tenant_id=tenant_id,
            status="active",
        ).order_by(UserAccount.username.asc()).all():
            roles = account.roles if isinstance(account.roles, list) else []
            eligible_roles = sorted({
                role.strip().lower().replace("_", "-")
                for role in roles
                if isinstance(role, str)
                and role.strip().lower().replace("_", "-") in _ASSISTED_NEW_ASSIGNMENT_ROLES
            })
            if not eligible_roles:
                continue
            attributes = account.attributes if isinstance(account.attributes, dict) else {}
            name = attributes.get("full_name") or attributes.get("display_name") or account.username
            representatives.append({
                "user_id": account.id,
                "name": str(name)[:160],
                "role": eligible_roles[0],
                "open_case_count": int(workload.get(account.id, 0)),
            })
        return jsonify({"items": representatives}), 200


@bp.get("/admin/assisted-cases/<case_id>/assignment-history")
@require_auth("manage:all_tenants")
def get_assisted_onboarding_assignment_history(case_id: str):
    tenant_id = _tenant_id(_principal())
    if not tenant_id:
        return jsonify({"error": "case_history_unavailable"}), 403
    with _session_factory()() as session:
        case = session.query(AssistedOnboardingCase.id).filter_by(
            id=case_id,
            tenant_id=tenant_id,
        ).first()
        if case is None:
            return jsonify({"error": "case_not_found"}), 404
        events = session.query(AuditEvent).filter_by(
            tenant_id=tenant_id,
            aggregate_type="assisted_onboarding_case",
            aggregate_id=case_id,
            event_type="assisted_case_assignment_changed",
        ).order_by(AuditEvent.created_at.asc(), AuditEvent.id.asc()).all()
        return jsonify({
            "items": [{
                "actor_user_id": event.actor,
                "previous_assignee_user_id": event.details.get("previous_assignee_user_id"),
                "assigned_to_user_id": event.details.get("assigned_to_user_id"),
                "action": event.details.get("action"),
                "reason": event.details.get("reason"),
                "created_at": _utc_isoformat(event.created_at),
            } for event in events],
        }), 200


def _serialize_assisted_activity(activity: AssistedOnboardingContactActivity) -> dict[str, Any]:
    try:
        details = json.loads(decrypt_value(activity.encrypted_details))
    except (ValueError, TypeError, json.JSONDecodeError):
        logger.exception("Assisted contact activity could not be decrypted (activity_id=%s).", activity.id)
        raise
    return {
        "id": activity.id,
        "actor_user_id": activity.actor_user_id,
        "activity_type": activity.activity_type,
        "contact_method": activity.contact_method,
        "outcome": activity.outcome,
        "summary": details.get("summary"),
        "next_action": details.get("next_action"),
        "occurred_at": _utc_isoformat(activity.occurred_at),
        "follow_up_at": _utc_isoformat(activity.follow_up_at) if activity.follow_up_at else None,
        "created_at": _utc_isoformat(activity.created_at),
    }


def _serialize_assisted_follow_up(task: AssistedOnboardingFollowUpTask) -> dict[str, Any]:
    try:
        details = json.loads(decrypt_value(task.encrypted_details))
    except (ValueError, TypeError, json.JSONDecodeError):
        logger.exception("Assisted follow-up task could not be decrypted (task_id=%s).", task.id)
        raise
    return {
        "id": task.id,
        "case_id": task.case_id,
        "source_activity_id": task.source_activity_id,
        "title": details.get("title"),
        "status": task.status,
        "due_at": _utc_isoformat(task.due_at),
        "created_by_user_id": task.created_by_user_id,
        "completed_at": _utc_isoformat(task.completed_at) if task.completed_at else None,
        "created_at": _utc_isoformat(task.created_at),
    }


def _serialize_assisted_session(item: AssistedOnboardingSession) -> dict[str, Any]:
    try:
        details = json.loads(decrypt_value(item.encrypted_details))
    except (ValueError, TypeError, json.JSONDecodeError):
        logger.exception("Assisted onboarding session could not be decrypted (session_id=%s).", item.id)
        raise
    return {
        "id": item.id,
        "case_id": item.case_id,
        "representative_user_id": item.representative_user_id,
        "created_by_user_id": item.created_by_user_id,
        "starts_at": _utc_isoformat(item.starts_at),
        "ends_at": _utc_isoformat(item.ends_at),
        "time_zone": item.time_zone,
        "session_type": item.session_type,
        "status": item.status,
        "location_or_link": details.get("location_or_link"),
        "agenda": details.get("agenda"),
        "internal_notes": details.get("internal_notes"),
        "created_at": _utc_isoformat(item.created_at),
        "updated_at": _utc_isoformat(item.updated_at),
    }


def _assisted_representative_account(session, tenant_id: str, user_id: str, *, lock: bool = False):
    query = session.query(UserAccount).filter_by(
        id=user_id,
        tenant_id=tenant_id,
        status="active",
    )
    if lock:
        query = query.with_for_update()
    account = query.first()
    roles = account.roles if account and isinstance(account.roles, list) else []
    eligible = any(
        isinstance(role, str)
        and role.strip().lower().replace("_", "-") in ASSISTED_ONBOARDING_REPRESENTATIVE_ROLES
        for role in roles
    )
    return account if eligible else None


def _assisted_representative_display_name(session, tenant_id: str, user_id: str) -> str | None:
    account = _assisted_representative_account(session, tenant_id, user_id)
    if account is None:
        return None
    attributes = account.attributes if isinstance(account.attributes, dict) else {}
    name = attributes.get("full_name") or attributes.get("display_name") or account.username
    return str(name).strip()[:160] or None


def _can_access_assisted_case(session, actor, case: AssistedOnboardingCase, *, lock: bool = False) -> bool:
    if AuthRBAC.check_permission(actor, "manage:all_tenants"):
        return True
    actor_id = _user_id(actor)
    if not actor_id or case.assigned_to_user_id != actor_id:
        return False
    return _assisted_representative_account(
        session,
        case.tenant_id,
        actor_id,
        lock=lock,
    ) is not None


def _assisted_session_conflicts(
    session,
    *,
    tenant_id: str,
    representative_user_id: str,
    starts_at: datetime,
    ends_at: datetime,
    exclude_session_id: str | None = None,
) -> bool:
    query = session.query(AssistedOnboardingSession.id).filter(
        AssistedOnboardingSession.tenant_id == tenant_id,
        AssistedOnboardingSession.representative_user_id == representative_user_id,
        AssistedOnboardingSession.status.in_(ACTIVE_ASSISTED_SESSION_STATUSES),
        AssistedOnboardingSession.starts_at < ends_at,
        AssistedOnboardingSession.ends_at > starts_at,
    )
    if exclude_session_id:
        query = query.filter(AssistedOnboardingSession.id != exclude_session_id)
    return query.with_for_update().first() is not None


def _assisted_session_notification(
    session,
    *,
    case: AssistedOnboardingCase,
    session_id: str,
    representative_user_id: str,
    status: str,
    starts_at: datetime,
    now: datetime,
) -> bool:
    scheduled_time = f" for {_utc_isoformat(starts_at)}" if status in {"scheduled", "rescheduled"} else ""
    message = f"An assisted onboarding session was {status.replace('_', ' ')}{scheduled_time}."
    _notify(
        session,
        tenant_id=case.tenant_id,
        user_id=representative_user_id,
        organization_id=case.organization_id,
        notification_type="assisted_session",
        title="Assisted onboarding session update",
        message=message,
        href=f"/assisted-onboarding?case={case.id}",
        idempotency_key=f"assisted-session:{session_id}:{status}:{now.isoformat()}",
    )
    customer_user_id = _assisted_case_customer_user_id(session, case)
    if customer_user_id:
        _notify(
            session,
            tenant_id=case.tenant_id,
            user_id=customer_user_id,
            organization_id=case.organization_id,
            notification_type="assisted_session",
            title="Onboarding session update",
            message=message,
            href="/onboarding",
            idempotency_key=f"assisted-session-customer:{session_id}:{status}:{now.isoformat()}",
        )
    return customer_user_id is not None


@bp.get("/admin/assisted-cases/<case_id>/activities")
@require_auth()
def list_assisted_case_activities(case_id: str):
    actor = _principal()
    tenant_id = _tenant_id(actor)
    if not tenant_id:
        return jsonify({"error": "case_activity_unavailable"}), 403
    with _session_factory()() as session:
        case = session.query(AssistedOnboardingCase).filter_by(
            id=case_id,
            tenant_id=tenant_id,
        ).first()
        if case is None or not _can_access_assisted_case(session, actor, case):
            return jsonify({"error": "case_not_found"}), 404
        activities = session.query(AssistedOnboardingContactActivity).filter_by(
            tenant_id=tenant_id,
            case_id=case_id,
        ).order_by(
            AssistedOnboardingContactActivity.occurred_at.desc(),
            AssistedOnboardingContactActivity.id.desc(),
        ).limit(200).all()
        try:
            return jsonify({"items": [_serialize_assisted_activity(item) for item in activities]}), 200
        except (ValueError, TypeError, json.JSONDecodeError):
            return jsonify({"error": "case_activity_unavailable"}), 503


@bp.post("/admin/assisted-cases/<case_id>/activities")
@require_auth()
def create_assisted_case_activity(case_id: str):
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or set(payload) - {
        "activity_type", "contact_method", "outcome", "summary", "occurred_at",
        "next_action", "follow_up_at",
    }:
        return jsonify({"error": "invalid_case_activity"}), 400
    activity_type = payload.get("activity_type")
    contact_method = payload.get("contact_method")
    outcome = payload.get("outcome")
    summary = payload.get("summary")
    next_action = payload.get("next_action", "")
    if (
        not isinstance(activity_type, str)
        or activity_type not in ASSISTED_ACTIVITY_TYPES
        or not isinstance(contact_method, str)
        or contact_method not in ASSISTED_CONTACT_METHODS
        or not isinstance(outcome, str)
        or outcome not in ASSISTED_CONTACT_OUTCOMES
        or not isinstance(summary, str)
        or not 5 <= len(summary.strip()) <= 2000
        or not isinstance(next_action, str)
        or len(next_action.strip()) > 500
    ):
        return jsonify({"error": "invalid_case_activity"}), 400
    now = _now()
    occurred_at = _parse_aware_datetime(payload.get("occurred_at")) if payload.get("occurred_at") else now
    follow_up_raw = payload.get("follow_up_at")
    follow_up_at = _parse_aware_datetime(follow_up_raw) if follow_up_raw else None
    if (
        occurred_at is None
        or (follow_up_raw and follow_up_at is None)
        or bool(next_action.strip()) != bool(follow_up_at)
        or (follow_up_at is not None and follow_up_at <= now)
    ):
        return jsonify({"error": "invalid_case_activity_time"}), 400
    actor = _principal()
    actor_id = _user_id(actor)
    tenant_id = _tenant_id(actor)
    activity_id = f"assisted_activity_{uuid.uuid4().hex[:20]}"
    task_id = f"assisted_follow_up_{uuid.uuid4().hex[:20]}" if follow_up_at else None
    details = {
        "summary": summary.strip(),
        "next_action": next_action.strip() or None,
    }
    with _session_factory()() as session:
        case = session.query(AssistedOnboardingCase).filter_by(
            id=case_id,
            tenant_id=tenant_id,
        ).with_for_update().first()
        if case is None or not _can_access_assisted_case(session, actor, case, lock=True):
            return jsonify({"error": "case_not_found"}), 404
        activity = AssistedOnboardingContactActivity(
            id=activity_id,
            tenant_id=tenant_id,
            case_id=case.id,
            actor_user_id=actor_id,
            activity_type=activity_type,
            contact_method=contact_method,
            outcome=outcome,
            encrypted_details=encrypt_value(json.dumps(details, ensure_ascii=False)),
            occurred_at=occurred_at,
            follow_up_at=follow_up_at,
            created_at=now,
        )
        session.add(activity)
        _record_assisted_case_audit(
            session,
            case=case,
            actor_user_id=actor_id,
            event_type="assisted_contact_activity_recorded",
            event_id=activity_id,
            details={
                "activity_type": activity_type,
                "contact_method": contact_method,
                "outcome": outcome,
                "follow_up_task_id": task_id,
            },
            now=now,
        )
        if task_id and follow_up_at:
            session.add(AssistedOnboardingFollowUpTask(
                id=task_id,
                tenant_id=tenant_id,
                case_id=case.id,
                source_activity_id=activity_id,
                created_by_user_id=actor_id,
                encrypted_details=encrypt_value(json.dumps({"title": next_action.strip()})),
                due_at=follow_up_at,
                status="open",
                created_at=now,
                updated_at=now,
            ))
            _record_assisted_case_audit(
                session,
                case=case,
                actor_user_id=actor_id,
                event_type="assisted_follow_up_created",
                event_id=task_id,
                details={"source_activity_id": activity_id},
                now=now,
            )
            if case.assigned_to_user_id:
                _notify(
                    session,
                    tenant_id=tenant_id,
                    user_id=case.assigned_to_user_id,
                    organization_id=case.organization_id,
                    notification_type="assisted_follow_up_due",
                    title="Assisted onboarding follow-up scheduled",
                    message="A follow-up task has been added to an assigned case.",
                    href=f"/assisted-onboarding?case={case.id}",
                    idempotency_key=f"assisted-follow-up:{task_id}",
                )
        try:
            session.commit()
        except SQLAlchemyError:
            session.rollback()
            logger.exception("Assisted contact activity could not be saved (case_id=%s).", case.id)
            return jsonify({"error": "case_activity_unavailable"}), 503
        session.refresh(activity)
        return jsonify({
            "activity": _serialize_assisted_activity(activity),
            "follow_up_task_id": task_id,
        }), 201


@bp.get("/admin/assisted-cases/<case_id>/follow-ups")
@require_auth()
def list_assisted_case_follow_ups(case_id: str):
    actor = _principal()
    tenant_id = _tenant_id(actor)
    requested_status = str(request.args.get("status") or "").strip().lower()
    if requested_status and requested_status not in {"open", "completed", "cancelled"}:
        return jsonify({"error": "invalid_follow_up_status"}), 400
    if not tenant_id:
        return jsonify({"error": "follow_up_unavailable"}), 403
    with _session_factory()() as session:
        case = session.query(AssistedOnboardingCase).filter_by(
            id=case_id,
            tenant_id=tenant_id,
        ).first()
        if case is None or not _can_access_assisted_case(session, actor, case):
            return jsonify({"error": "case_not_found"}), 404
        query = session.query(AssistedOnboardingFollowUpTask).filter_by(
            tenant_id=tenant_id,
            case_id=case_id,
        )
        if requested_status:
            query = query.filter_by(status=requested_status)
        tasks = query.order_by(
            AssistedOnboardingFollowUpTask.due_at.asc(),
            AssistedOnboardingFollowUpTask.id.asc(),
        ).limit(200).all()
        try:
            return jsonify({"items": [_serialize_assisted_follow_up(item) for item in tasks]}), 200
        except (ValueError, TypeError, json.JSONDecodeError):
            return jsonify({"error": "follow_up_unavailable"}), 503


@bp.post("/admin/assisted-cases/<case_id>/follow-ups")
@require_auth()
def create_assisted_case_follow_up(case_id: str):
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or set(payload) != {"title", "due_at"}:
        return jsonify({"error": "invalid_follow_up"}), 400
    title = payload.get("title")
    due_at = _parse_aware_datetime(payload.get("due_at"))
    now = _now()
    if (
        not isinstance(title, str)
        or not 3 <= len(title.strip()) <= 500
        or due_at is None
        or due_at <= now
    ):
        return jsonify({"error": "invalid_follow_up"}), 400
    actor = _principal()
    tenant_id = _tenant_id(actor)
    actor_id = _user_id(actor)
    task_id = f"assisted_follow_up_{uuid.uuid4().hex[:20]}"
    with _session_factory()() as session:
        case = session.query(AssistedOnboardingCase).filter_by(
            id=case_id,
            tenant_id=tenant_id,
        ).with_for_update().first()
        if case is None or not _can_access_assisted_case(session, actor, case, lock=True):
            return jsonify({"error": "case_not_found"}), 404
        task = AssistedOnboardingFollowUpTask(
            id=task_id,
            tenant_id=tenant_id,
            case_id=case.id,
            created_by_user_id=actor_id,
            encrypted_details=encrypt_value(json.dumps({"title": title.strip()})),
            due_at=due_at,
            status="open",
            created_at=now,
            updated_at=now,
        )
        session.add(task)
        _record_assisted_case_audit(
            session,
            case=case,
            actor_user_id=actor_id,
            event_type="assisted_follow_up_created",
            event_id=task_id,
            details={"source_activity_id": None},
            now=now,
        )
        if case.assigned_to_user_id:
            _notify(
                session,
                tenant_id=tenant_id,
                user_id=case.assigned_to_user_id,
                organization_id=case.organization_id,
                notification_type="assisted_follow_up_due",
                title="Assisted onboarding follow-up scheduled",
                message="A follow-up task has been added to an assigned case.",
                href=f"/assisted-onboarding?case={case.id}",
                idempotency_key=f"assisted-follow-up:{task_id}",
            )
        try:
            session.commit()
            return jsonify({"task": _serialize_assisted_follow_up(task)}), 201
        except SQLAlchemyError:
            session.rollback()
            logger.exception("Assisted follow-up could not be created (case_id=%s).", case.id)
            return jsonify({"error": "follow_up_unavailable"}), 503


@bp.patch("/admin/assisted-cases/<case_id>/follow-ups/<task_id>")
@require_auth()
def update_assisted_case_follow_up(case_id: str, task_id: str):
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or set(payload) != {"status"}:
        return jsonify({"error": "invalid_follow_up_update"}), 400
    requested_status = payload.get("status")
    if not isinstance(requested_status, str) or requested_status not in {"completed", "cancelled"}:
        return jsonify({"error": "invalid_follow_up_status"}), 400
    actor = _principal()
    tenant_id = _tenant_id(actor)
    actor_id = _user_id(actor)
    now = _now()
    with _session_factory()() as session:
        task = session.query(AssistedOnboardingFollowUpTask).filter_by(
            id=task_id,
            tenant_id=tenant_id,
            case_id=case_id,
        ).with_for_update().first()
        if task is None:
            return jsonify({"error": "follow_up_not_found"}), 404
        case = session.query(AssistedOnboardingCase).filter_by(
            id=case_id,
            tenant_id=tenant_id,
        ).with_for_update().first()
        if case is None or not _can_access_assisted_case(session, actor, case, lock=True):
            return jsonify({"error": "follow_up_not_found"}), 404
        if task.status != "open":
            if task.status == requested_status:
                return jsonify({"task": _serialize_assisted_follow_up(task)}), 200
            return jsonify({"error": "invalid_follow_up_transition"}), 409
        task.status = requested_status
        task.completed_at = now if requested_status == "completed" else None
        task.updated_at = now
        if case is not None:
            _record_assisted_case_audit(
                session,
                case=case,
                actor_user_id=actor_id,
                event_type="assisted_follow_up_updated",
                event_id=task.id,
                details={"status": requested_status},
                now=now,
            )
        try:
            session.commit()
            return jsonify({"task": _serialize_assisted_follow_up(task)}), 200
        except SQLAlchemyError:
            session.rollback()
            logger.exception("Assisted follow-up could not be updated (task_id=%s).", task_id)
            return jsonify({"error": "follow_up_unavailable"}), 503


@bp.get("/admin/assisted-cases/<case_id>/sessions")
@require_auth()
def list_assisted_case_sessions(case_id: str):
    actor = _principal()
    tenant_id = _tenant_id(actor)
    if not tenant_id:
        return jsonify({"error": "session_unavailable"}), 403
    with _session_factory()() as session:
        case = session.query(AssistedOnboardingCase).filter_by(
            id=case_id,
            tenant_id=tenant_id,
        ).first()
        if case is None or not _can_access_assisted_case(session, actor, case):
            return jsonify({"error": "case_not_found"}), 404
        sessions = session.query(AssistedOnboardingSession).filter_by(
            tenant_id=tenant_id,
            case_id=case_id,
        ).order_by(
            AssistedOnboardingSession.starts_at.asc(),
            AssistedOnboardingSession.id.asc(),
        ).limit(200).all()
        try:
            return jsonify({"items": [_serialize_assisted_session(item) for item in sessions]}), 200
        except (ValueError, TypeError, json.JSONDecodeError):
            return jsonify({"error": "session_unavailable"}), 503


@bp.post("/admin/assisted-cases/<case_id>/sessions")
@require_auth()
def create_assisted_case_session(case_id: str):
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or set(payload) - {
        "starts_at", "ends_at", "time_zone", "session_type",
        "location_or_link", "agenda", "internal_notes",
    }:
        return jsonify({"error": "invalid_session"}), 400
    starts_at = _parse_aware_datetime(payload.get("starts_at"))
    ends_at = _parse_aware_datetime(payload.get("ends_at"))
    time_zone = payload.get("time_zone")
    session_type = payload.get("session_type")
    location = payload.get("location_or_link", "")
    agenda = payload.get("agenda", "")
    internal_notes = payload.get("internal_notes", "")
    if (
        starts_at is None
        or ends_at is None
        or starts_at >= ends_at
        or starts_at <= _now()
        or not isinstance(time_zone, str)
        or len(time_zone) > 64
        or not isinstance(session_type, str)
        or session_type not in ASSISTED_SESSION_TYPES
        or not isinstance(location, str)
        or len(location.strip()) > 500
        or not isinstance(agenda, str)
        or len(agenda.strip()) > 2000
        or not isinstance(internal_notes, str)
        or len(internal_notes.strip()) > 2000
    ):
        return jsonify({"error": "invalid_session"}), 400
    try:
        ZoneInfo(time_zone)
    except (ZoneInfoNotFoundError, ValueError):
        return jsonify({"error": "invalid_session_timezone"}), 400
    normalized_location = location.strip()
    if session_type in {"in_person", "video_meeting"} and not normalized_location:
        return jsonify({"error": "session_location_required"}), 400
    if session_type == "video_meeting":
        parsed_location = urlparse(normalized_location)
        if parsed_location.scheme != "https" or not parsed_location.netloc:
            return jsonify({"error": "invalid_meeting_link"}), 400

    actor = _principal()
    tenant_id = _tenant_id(actor)
    actor_id = _user_id(actor)
    now = _now()
    session_id = f"assisted_session_{uuid.uuid4().hex[:20]}"
    encrypted_details = encrypt_value(json.dumps({
        "location_or_link": normalized_location or None,
        "agenda": agenda.strip() or None,
        "internal_notes": internal_notes.strip() or None,
    }, ensure_ascii=False))
    with _session_factory()() as session:
        case = session.query(AssistedOnboardingCase).filter_by(
            id=case_id,
            tenant_id=tenant_id,
        ).with_for_update().first()
        if case is None or not _can_access_assisted_case(session, actor, case, lock=True):
            return jsonify({"error": "case_not_found"}), 404
        representative_id = case.assigned_to_user_id
        if not representative_id or _assisted_representative_account(
            session,
            tenant_id,
            representative_id,
            lock=True,
        ) is None:
            return jsonify({"error": "case_representative_unavailable"}), 409
        if _assisted_session_conflicts(
            session,
            tenant_id=tenant_id,
            representative_user_id=representative_id,
            starts_at=starts_at,
            ends_at=ends_at,
        ):
            return jsonify({"error": "session_schedule_conflict"}), 409
        item = AssistedOnboardingSession(
            id=session_id,
            tenant_id=tenant_id,
            case_id=case.id,
            representative_user_id=representative_id,
            created_by_user_id=actor_id,
            starts_at=starts_at,
            ends_at=ends_at,
            time_zone=time_zone,
            session_type=session_type,
            status="scheduled",
            encrypted_details=encrypted_details,
            created_at=now,
            updated_at=now,
        )
        session.add(item)
        _record_assisted_case_audit(
            session,
            case=case,
            actor_user_id=actor_id,
            event_type="assisted_session_scheduled",
            event_id=session_id,
            details={
                "starts_at": _utc_isoformat(starts_at),
                "ends_at": _utc_isoformat(ends_at),
                "time_zone": time_zone,
                "session_type": session_type,
            },
            now=now,
        )
        business_notification_created = _assisted_session_notification(
            session,
            case=case,
            session_id=session_id,
            representative_user_id=representative_id,
            status="scheduled",
            starts_at=starts_at,
            now=now,
        )
        try:
            session.commit()
        except SQLAlchemyError:
            session.rollback()
            logger.exception("Assisted session could not be scheduled (case_id=%s).", case.id)
            return jsonify({"error": "session_unavailable"}), 503
        return jsonify({
            "session": _serialize_assisted_session(item),
            "business_notification_created": business_notification_created,
        }), 201


@bp.patch("/admin/assisted-sessions/<session_id>")
@require_auth()
def update_assisted_onboarding_session(session_id: str):
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "invalid_session_update"}), 400
    allowed = {"status", "starts_at", "ends_at", "time_zone", "location_or_link", "agenda"}
    if set(payload) - allowed or not payload:
        return jsonify({"error": "invalid_session_update"}), 400
    schedule_keys = {"starts_at", "ends_at", "time_zone"}
    reschedule = bool(schedule_keys & set(payload))
    if reschedule and not schedule_keys.issubset(payload):
        return jsonify({"error": "invalid_session_schedule"}), 400
    if reschedule and "status" in payload:
        return jsonify({"error": "invalid_session_update"}), 400
    if not reschedule and set(payload) != {"status"}:
        return jsonify({"error": "invalid_session_update"}), 400

    actor = _principal()
    tenant_id = _tenant_id(actor)
    actor_id = _user_id(actor)
    now = _now()
    with _session_factory()() as session:
        item = session.query(AssistedOnboardingSession).filter_by(
            id=session_id,
            tenant_id=tenant_id,
        ).with_for_update().first()
        if item is None:
            return jsonify({"error": "session_not_found"}), 404
        case = session.query(AssistedOnboardingCase).filter_by(
            id=item.case_id,
            tenant_id=tenant_id,
        ).with_for_update().first()
        if case is None or not _can_access_assisted_case(session, actor, case, lock=True):
            return jsonify({"error": "session_not_found"}), 404
        try:
            details = json.loads(decrypt_value(item.encrypted_details))
        except (ValueError, TypeError, json.JSONDecodeError):
            logger.exception("Assisted session could not be decrypted (session_id=%s).", item.id)
            return jsonify({"error": "session_unavailable"}), 503
        if not isinstance(details, dict):
            return jsonify({"error": "session_unavailable"}), 503

        if reschedule:
            if item.status not in ACTIVE_ASSISTED_SESSION_STATUSES:
                return jsonify({"error": "invalid_session_transition"}), 409
            starts_at = _parse_aware_datetime(payload.get("starts_at"))
            ends_at = _parse_aware_datetime(payload.get("ends_at"))
            time_zone = payload.get("time_zone")
            if (
                starts_at is None
                or ends_at is None
                or starts_at >= ends_at
                or starts_at <= now
                or not isinstance(time_zone, str)
                or len(time_zone) > 64
            ):
                return jsonify({"error": "invalid_session_schedule"}), 400
            try:
                ZoneInfo(time_zone)
            except (ZoneInfoNotFoundError, ValueError):
                return jsonify({"error": "invalid_session_timezone"}), 400
            if not _assisted_representative_account(
                session,
                tenant_id,
                item.representative_user_id,
                lock=True,
            ):
                return jsonify({"error": "case_representative_unavailable"}), 409
            if _assisted_session_conflicts(
                session,
                tenant_id=tenant_id,
                representative_user_id=item.representative_user_id,
                starts_at=starts_at,
                ends_at=ends_at,
                exclude_session_id=item.id,
            ):
                return jsonify({"error": "session_schedule_conflict"}), 409
            if "location_or_link" in payload:
                location = payload.get("location_or_link")
                if not isinstance(location, str) or len(location.strip()) > 500:
                    return jsonify({"error": "invalid_session_location"}), 400
                if item.session_type in {"in_person", "video_meeting"} and not location.strip():
                    return jsonify({"error": "session_location_required"}), 400
                if item.session_type == "video_meeting":
                    parsed_location = urlparse(location.strip())
                    if parsed_location.scheme != "https" or not parsed_location.netloc:
                        return jsonify({"error": "invalid_meeting_link"}), 400
                details["location_or_link"] = location.strip() or None
            if "agenda" in payload:
                agenda = payload.get("agenda")
                if not isinstance(agenda, str) or len(agenda.strip()) > 2000:
                    return jsonify({"error": "invalid_session_agenda"}), 400
                details["agenda"] = agenda.strip() or None
            item.starts_at = starts_at
            item.ends_at = ends_at
            item.time_zone = time_zone
            item.status = "rescheduled"
            item.encrypted_details = encrypt_value(json.dumps(details, ensure_ascii=False))
            event_type = "assisted_session_rescheduled"
        else:
            requested_status = payload.get("status")
            transitions = {
                "scheduled": {"confirmed", "completed", "cancelled", "missed"},
                "confirmed": {"completed", "cancelled", "missed"},
                "rescheduled": {"confirmed", "completed", "cancelled", "missed"},
            }
            if not isinstance(requested_status, str) or requested_status not in transitions.get(item.status, set()):
                return jsonify({"error": "invalid_session_transition"}), 409
            if requested_status == "completed" and now < item.ends_at:
                return jsonify({"error": "session_not_ended"}), 409
            if requested_status == "missed" and now < item.starts_at:
                return jsonify({"error": "session_not_started"}), 409
            item.status = requested_status
            event_type = f"assisted_session_{requested_status}"

        item.updated_at = now
        _record_assisted_case_audit(
            session,
            case=case,
            actor_user_id=actor_id,
            event_type=event_type,
            event_id=f"{item.id}:{uuid.uuid4().hex}",
            details={
                "session_id": item.id,
                "status": item.status,
                "starts_at": _utc_isoformat(item.starts_at),
                "ends_at": _utc_isoformat(item.ends_at),
            },
            now=now,
        )
        business_notification_created = _assisted_session_notification(
            session,
            case=case,
            session_id=item.id,
            representative_user_id=item.representative_user_id,
            status=item.status,
            starts_at=item.starts_at,
            now=now,
        )
        try:
            session.commit()
        except SQLAlchemyError:
            session.rollback()
            logger.exception("Assisted session could not be updated (session_id=%s).", item.id)
            return jsonify({"error": "session_unavailable"}), 503
        return jsonify({
            "session": _serialize_assisted_session(item),
            "business_notification_created": business_notification_created,
        }), 200


@bp.post("/admin/assisted-cases")
@require_auth("manage:all_tenants")
def create_assisted_onboarding_case():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "invalid_case"}), 400
    name = payload.get("organization_name")
    email = _email(payload.get("administrator_email"))
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > 160 or not email:
        return jsonify({"error": "invalid_case"}), 400
    details = {
        "organization_name": name.strip(),
        "administrator_email": email,
        "registration_number": str(payload.get("registration_number") or "").strip()[:80],
        "organization_type": str(payload.get("organization_type") or "").strip()[:80],
        "contact_phone": str(payload.get("contact_phone") or "").strip()[:32],
        "notes": str(payload.get("notes") or "").strip()[:1000],
    }
    if len(json.dumps(details, ensure_ascii=False).encode("utf-8")) > MAX_CASE_DETAILS_BYTES:
        return jsonify({"error": "invalid_case"}), 400
    actor = _principal()
    tenant_id = _tenant_id(actor)
    actor_id = _user_id(actor)
    if not tenant_id or not actor_id:
        return jsonify({"error": "case_create_unavailable"}), 403
    case = AssistedOnboardingCase(
        id=f"assist_{uuid.uuid4().hex[:20]}",
        tenant_id=tenant_id,
        assigned_to_user_id=None,
        created_by_user_id=actor_id,
        status="open",
        encrypted_details=encrypt_value(json.dumps(details, ensure_ascii=False)),
        created_at=_now(),
        updated_at=_now(),
    )
    try:
        with _session_factory()() as session:
            session.add(case)
            session.commit()
        return jsonify({"case": _serialize_case(case, include_details=False)}), 201
    except SQLAlchemyError:
        logger.exception("Assisted onboarding case could not be created (case_id=%s).", case.id)
        return jsonify({"error": "case_create_unavailable"}), 503


@bp.patch("/admin/assisted-cases/<case_id>")
@require_auth("manage:all_tenants")
def update_assisted_onboarding_case(case_id: str):
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "invalid_case_update"}), 400
    if set(payload) - {"status", "assigned_to_user_id", "assignment_reason", "notes", "details"}:
        return jsonify({"error": "invalid_case_update"}), 400
    assignment_reason = payload.get("assignment_reason")
    if assignment_reason is not None and (
        "assigned_to_user_id" not in payload
        or not isinstance(assignment_reason, str)
        or len(assignment_reason.strip()) > 500
    ):
        return jsonify({"error": "invalid_assignment_reason"}), 400
    actor = _principal()
    tenant_id = _tenant_id(actor)
    actor_id = _user_id(actor)
    with _session_factory()() as session:
        case = session.query(AssistedOnboardingCase).filter_by(
            id=case_id,
            tenant_id=tenant_id,
        ).with_for_update().first()
        if case is None:
            return jsonify({"error": "case_not_found"}), 404
        application = _latest_organization_application(session, case.organization_id) if case.organization_id else None
        if case.status in _ASSISTED_TERMINAL_CASE_STATES or (
            application is not None
            and application.application_status not in _ASSISTED_DRAFT_APPLICATION_STATES
            and set(payload) & {"status", "details"}
        ):
            return jsonify({"error": "case_not_editable"}), 409
        changed_fields: list[str] = []
        if "status" in payload:
            requested_status = payload.get("status")
            allowed_statuses = {
                "open", "information_collection", "document_collection",
                "administrator_pending", "awaiting_administrator", "invitation_sent",
                "awaiting_admin_review", "admin_review_in_progress",
                "ready_for_submission", "in_progress",
            }
            if not isinstance(requested_status, str) or requested_status not in allowed_statuses:
                return jsonify({"error": "invalid_case_status"}), 400
            before_status = case.status
            if requested_status == before_status:
                pass
            elif before_status in {"closed", "cancelled", "rejected", "withdrawn", "active"}:
                return jsonify({"error": "invalid_case_status_transition"}), 409
            else:
                case.status = requested_status
                changed_fields.append("status")
        previous_assignee = case.assigned_to_user_id
        assignment_changed = False
        if "assigned_to_user_id" in payload:
            assigned = payload.get("assigned_to_user_id")
            if assigned is not None and (not isinstance(assigned, str) or not assigned.strip()):
                return jsonify({"error": "invalid_case_assignment"}), 400
            next_assignee = assigned.strip() if isinstance(assigned, str) else None
            if next_assignee != case.assigned_to_user_id:
                if next_assignee:
                    account = session.query(UserAccount).filter_by(
                        id=next_assignee,
                        tenant_id=tenant_id,
                        status="active",
                    ).with_for_update().first()
                    roles = account.roles if account and isinstance(account.roles, list) else []
                    eligible = any(
                        isinstance(role, str)
                        and role.strip().lower().replace("_", "-")
                        in _ASSISTED_NEW_ASSIGNMENT_ROLES
                        for role in roles
                    )
                    if not eligible:
                        return jsonify({"error": "ineligible_case_assignee"}), 400
                case.assigned_to_user_id = next_assignee
                changed_fields.append("assigned_to_user_id")
                assignment_changed = True
        if "notes" in payload or "details" in payload:
            try:
                details = json.loads(decrypt_value(case.encrypted_details))
            except (ValueError, TypeError, json.JSONDecodeError):
                return jsonify({"error": "case_data_unavailable"}), 500
            if not isinstance(details, dict):
                return jsonify({"error": "case_data_unavailable"}), 500
            updated_details = dict(details)
            if "details" in payload:
                incoming = payload["details"]
                if not isinstance(incoming, dict):
                    return jsonify({"error": "invalid_case_details"}), 400
                for key, raw_value in incoming.items():
                    limit = CASE_PROFILE_FIELD_LIMITS.get(key)
                    if limit is None or not isinstance(raw_value, str):
                        return jsonify({"error": "invalid_case_details"}), 400
                    value = raw_value.strip()
                    if len(value) > limit:
                        return jsonify({"error": "invalid_case_details"}), 400
                    if key in CASE_EMAIL_FIELDS and value:
                        value = _email(value)
                        if not value:
                            return jsonify({"error": "invalid_case_details"}), 400
                    if key in CASE_PHONE_FIELDS and value and not re.fullmatch(r"\+[1-9]\d{7,14}", value):
                        return jsonify({"error": "invalid_case_details"}), 400
                    if key == "website" and value and not re.fullmatch(r"https?://[^\s]+", value, re.IGNORECASE):
                        return jsonify({"error": "invalid_case_details"}), 400
                    if key in {"organization_name", "organization_type"} and not value:
                        return jsonify({"error": "invalid_case_details"}), 400
                    if updated_details.get(key) != value:
                        changed_fields.append(key)
                    updated_details[key] = value
            if "notes" in payload:
                notes = payload["notes"]
                if not isinstance(notes, str) or len(notes) > 1000:
                    return jsonify({"error": "invalid_case_notes"}), 400
                normalized_notes = notes.strip()
                if updated_details.get("notes") != normalized_notes:
                    changed_fields.append("notes")
                updated_details["notes"] = normalized_notes
            if case.invitation_id and CASE_PROFILE_FIELD_LIMITS.keys() & set(changed_fields):
                invitation = session.query(OrganizationInvitation).filter_by(
                    id=case.invitation_id,
                    tenant_id=tenant_id,
                ).with_for_update().first()
                if invitation is not None and invitation.status in {"pending", "accepted"}:
                    return jsonify({"error": "case_profile_locked_after_invitation"}), 409
            if len(json.dumps(updated_details, ensure_ascii=False).encode("utf-8")) > MAX_CASE_DETAILS_BYTES:
                return jsonify({"error": "case_data_too_large"}), 400
            organization = None
            if case.organization_id and ({"organization_name", "registration_number"} & set(changed_fields)):
                organization = session.query(Organization).filter_by(
                    id=case.organization_id,
                    tenant_id=tenant_id,
                ).with_for_update().first()
                if organization is None or organization.status != "draft":
                    return jsonify({"error": "organization_not_editable"}), 409
                next_name = updated_details.get("organization_name", organization.name).strip()
                next_slug = _slug(next_name)
                if not next_slug:
                    return jsonify({"error": "invalid_case_details"}), 400
                duplicate_query = session.query(Organization.id).filter(
                    Organization.tenant_id == tenant_id,
                    Organization.id != organization.id,
                    Organization.slug == next_slug,
                )
                if duplicate_query.first() is not None:
                    return jsonify({"error": "organization_already_exists"}), 409
                next_registration_digest = organization.registration_number_digest
                if "registration_number" in changed_fields:
                    next_registration_digest = _registration_digest(
                        updated_details.get("registration_number", ""),
                    )
                    if next_registration_digest and session.query(Organization.id).filter(
                        Organization.tenant_id == tenant_id,
                        Organization.id != organization.id,
                        Organization.registration_number_digest == next_registration_digest,
                    ).first() is not None:
                        return jsonify({"error": "organization_already_exists"}), 409
                organization.name = next_name
                organization.slug = next_slug
                organization.registration_number_digest = next_registration_digest
                organization.updated_at = _now()
            case.encrypted_details = encrypt_value(json.dumps(updated_details, ensure_ascii=False))
        if "status" not in payload:
            if case.status == "open":
                case.status = "in_progress"
                changed_fields.append("status")
        case.updated_at = _now()
        if assignment_changed:
            _record_assisted_assignment(
                session,
                case=case,
                actor_user_id=actor_id,
                previous_assignee=previous_assignee,
                assigned_user_id=case.assigned_to_user_id,
                reason=(assignment_reason.strip() or None) if isinstance(assignment_reason, str) else None,
                now=case.updated_at,
            )
        if case.organization_id:
            _event(
                session,
                tenant_id=tenant_id,
                organization_id=case.organization_id,
                event_type="assisted_case_updated",
                idempotency_key=f"assisted-case-updated:{case.id}:{uuid.uuid4().hex}",
                actor_user_id=_user_id(actor),
                visibility="internal",
                details={
                    "changed_fields": sorted(set(changed_fields)),
                    "status": case.status,
                },
            )
        session.commit()
        return jsonify({"case": _serialize_case(case, include_details=True)}), 200


@bp.post("/admin/assisted-cases/<case_id>/cancel")
@require_auth("manage:all_tenants")
def cancel_assisted_onboarding_case(case_id: str):
    actor = _principal()
    tenant_id = _tenant_id(actor)
    with _session_factory()() as session:
        reference = session.query(AssistedOnboardingCase).filter_by(id=case_id, tenant_id=tenant_id).first()
        if reference is None:
            return jsonify({"error": "case_not_found"}), 404
        invitation_id = reference.invitation_id
        invitation = session.query(OrganizationInvitation).filter_by(
            id=invitation_id, tenant_id=tenant_id,
        ).with_for_update().first() if invitation_id else None
        case = session.query(AssistedOnboardingCase).filter_by(
            id=case_id, tenant_id=tenant_id,
        ).populate_existing().with_for_update().first()
        if case is None:
            return jsonify({"error": "case_not_found"}), 404
        application = _latest_organization_application(session, case.organization_id) if case.organization_id else None
        if (
            case.invitation_id != invitation_id
            or case.status in _ASSISTED_TERMINAL_CASE_STATES
            or (invitation is not None and invitation.status == "accepted")
            or (
                application is not None
                and (
                    application.application_status not in _ASSISTED_DRAFT_APPLICATION_STATES
                    or application.submitted_at is not None
                )
            )
        ):
            return jsonify({"error": "case_not_cancellable"}), 409
        case.status = "cancelled"
        case.updated_at = _now()
        if invitation is not None and invitation.status == "pending":
            invitation.status = "revoked"
            invitation.revoked_at = _now()
        if application is not None:
            application.application_status = "WITHDRAWN"
            application.customer_status_explanation = "This assisted onboarding case was cancelled before submission."
            application.updated_at = _now()
        session.commit()
        return jsonify({"id": case.id, "status": case.status}), 200


@bp.post("/admin/assisted-cases/<case_id>/invite-administrator")
@require_auth("manage:all_tenants")
def invite_assisted_onboarding_administrator(case_id: str):
    try:
        app_url = one_time_email_app_origin()
    except ValueError:
        return jsonify({"error": "invitation_email_unavailable"}), 503
    actor = _principal()
    actor_id = _user_id(actor)
    tenant_id = _tenant_id(actor)
    invitation = organization = None
    token = ""
    case = None
    try:
        with _session_factory()() as session:
            with session.begin():
                case = session.query(AssistedOnboardingCase).filter_by(
                    id=case_id,
                    tenant_id=tenant_id,
                ).with_for_update().first()
                if case is None:
                    return jsonify({"error": "case_not_found"}), 404
                if case.status in _ASSISTED_TERMINAL_CASE_STATES:
                    return jsonify({"error": "assisted_case_not_editable"}), 409
                old_invitation = None
                if case.invitation_id:
                    old_invitation = session.query(OrganizationInvitation).filter_by(
                        id=case.invitation_id,
                        tenant_id=tenant_id,
                    ).first()
                    if old_invitation is not None:
                        if old_invitation.status == "accepted":
                            return jsonify({"error": "assisted_case_not_editable"}), 409
                        if old_invitation.status == "pending":
                            if _utc_isoformat(old_invitation.expires_at) > _utc_isoformat(_now()):
                                return jsonify({"error": "invitation_already_pending"}), 409
                            old_invitation.status = "expired"
                existing_application = (
                    _latest_organization_application(session, case.organization_id)
                    if case.organization_id else None
                )
                if existing_application is not None and (
                    old_invitation is None
                    or existing_application.invitation_id != old_invitation.id
                    or existing_application.assisted_case_id != case.id
                    or existing_application.application_status != "INVITED"
                    or existing_application.submitted_at is not None
                    or existing_application.requested_by_user_id != old_invitation.invited_by_user_id
                ):
                    return jsonify({"error": "assisted_case_not_editable"}), 409
                details = json.loads(decrypt_value(case.encrypted_details))
                email = _email(details.get("administrator_email"))
                if not email:
                    raise ValueError("Assisted case administrator is unavailable")
                if not _onboarding_administrator_is_eligible(session, email, tenant_id, case.organization_id):
                    # Roll back any tentative expiry update; never mutate the
                    # case or its invitation on an identity conflict.
                    raise AssistedAdministratorConflict()
                organization, invitation, token = _make_organization_and_invitation(
                    session,
                    tenant_id=tenant_id,
                    actor_user_id=actor_id,
                    organization_name=details["organization_name"],
                    administrator_email=details["administrator_email"],
                    registration_number=details.get("registration_number"),
                    assisted_case_id=case.id,
                    existing_organization_id=case.organization_id,
                    intended_administrator_name=details.get("administrator_name"),
                )
                if existing_application is None:
                    _create_invited_submission(
                        session, tenant_id=tenant_id, organization=organization, invitation=invitation,
                        applicant_user_id=actor_id, assisted_case_id=case.id,
                    )
                else:
                    workflow = session.query(OrganizationApproval).filter_by(
                        id=existing_application.activation_workflow_id, tenant_id=tenant_id,
                        organization_id=organization.id, status="pending",
                    ).with_for_update().first()
                    if workflow is None:
                        raise AssistedHandoffConflict("Approval workflow is not available")
                    prior_metadata = dict(existing_application.metadata_json or {})
                    prior_metadata.setdefault("assisted_invitation_created_by", old_invitation.invited_by_user_id)
                    existing_application.metadata_json = {**prior_metadata, "invitation_id": invitation.id}
                    existing_application.invitation_id = invitation.id
                    existing_application.requested_by_user_id = actor_id
                    workflow.requested_by = actor_id
                    workflow.approval_metadata = {
                        **dict(workflow.approval_metadata or {}), "invitation_id": invitation.id,
                    }
                case.organization_id = organization.id
                case.invitation_id = invitation.id
                case.status = "awaiting_administrator"
                case.updated_at = _now()
                if old_invitation is not None:
                    _event(
                        session, tenant_id=tenant_id, organization_id=organization.id,
                        submission_id=existing_application.id if existing_application is not None else None,
                        event_type="assisted_invitation_replaced",
                        idempotency_key=f"assisted-invitation-replaced:{invitation.id}",
                        actor_user_id=actor_id, visibility="internal",
                        details={"previous_invitation_id": old_invitation.id, "invitation_id": invitation.id},
                    )
        result = _invitation_email(
            invitation_id=invitation.id,
            email=invitation.email,
            role=invitation.role,
            token=token,
            organization_id=organization.id,
            organization_name=organization.name,
            inviter=actor_id,
            app_url=app_url,
        )
        with _session_factory()() as session:
            with session.begin():
                stored = session.query(OrganizationInvitation).filter_by(
                    id=invitation.id,
                    tenant_id=tenant_id,
                    organization_id=organization.id,
                ).with_for_update().first()
                if stored is not None:
                    stored.provider_status = "accepted" if result.ok else "failed"
                    if result.ok:
                        stored.last_sent_at = _now()
                    if not result.ok and stored.status == "pending":
                        stored.status = "revoked"
                case_row = session.query(AssistedOnboardingCase).filter_by(
                    id=case_id,
                    tenant_id=tenant_id,
                ).with_for_update().first()
                if (
                    case_row is not None and case_row.invitation_id == invitation.id
                    and case_row.status == "awaiting_administrator" and not result.ok
                ):
                    case_row.status = "open"
                    case_row.updated_at = _now()
        if not result.ok:
            return jsonify({"error": "invitation_email_unavailable"}), 503
        return jsonify({
            "case_id": case_id,
            "organization_id": organization.id,
            "invitation": _serialize_invitation(invitation),
            "email_accepted": True,
            "delivery_confirmed": False,
        }), 201
    except AssistedAdministratorConflict:
        return _administrator_conflict()
    except AssistedHandoffConflict:
        return jsonify({"error": "assisted_case_not_editable"}), 409
    except (ValueError, KeyError, TypeError, json.JSONDecodeError):
        return jsonify({"error": "case_data_invalid"}), 409
    except IntegrityError:
        return jsonify({"error": "organization_already_exists"}), 409
    except SQLAlchemyError:
        logger.exception("Assisted administrator invitation failed (case_id=%s).", case_id)
        return jsonify({"error": "invitation_create_unavailable"}), 503


@bp.get("/admin/organizations/<organization_id>/provisioning")
@require_auth("manage:all_tenants")
def onboarding_provisioning_status(organization_id: str):
    with _session_factory()() as session:
        submission = _latest_organization_application(session, organization_id)
        if submission is None:
            return jsonify({"error": "provisioning_not_found"}), 404
        if request.args.get("method") == "ASSISTED" and (
            submission.onboarding_method != "ASSISTED"
            or submission.tenant_id != _tenant_id(_principal())
        ):
            return jsonify({"error": "provisioning_not_found"}), 404
        requested_reference = request.args.get("application_reference")
        if requested_reference and requested_reference != submission.application_reference:
            return jsonify({"error": "provisioning_application_changed"}), 409
        job = session.query(OnboardingProvisioningJob).filter_by(
            tenant_id=submission.tenant_id,
            organization_id=organization_id,
            submission_id=submission.id,
        ).first()
        return jsonify({
            "application_reference": submission.application_reference,
            "application_status": submission.application_status,
            "provisioning_status": submission.provisioning_status,
            "job": None if job is None else {
                "id": job.id,
                "status": job.status,
                "attempt_count": job.attempt_count,
                "last_error_code": job.last_error_code,
                "started_at": job.created_at.isoformat(),
                "completed_at": job.completed_at.isoformat() if job.completed_at else None,
            },
            "steps": [
                {
                    "attempt_number": step.attempt_number,
                    "step_order": step.step_order,
                    "step_key": step.step_key,
                    "status": step.status,
                    "error_code": step.error_code,
                    "created_at": step.created_at.isoformat(),
                    "completed_at": step.completed_at.isoformat(),
                }
                for step in (
                    session.query(OnboardingProvisioningStep)
                    .filter_by(
                        tenant_id=submission.tenant_id,
                        organization_id=organization_id,
                        submission_id=submission.id,
                    )
                    .order_by(
                        OnboardingProvisioningStep.attempt_number.asc(),
                        OnboardingProvisioningStep.step_order.asc(),
                    )
                    .all()
                )
            ],
        }), 200


@bp.post("/admin/organizations/<organization_id>/provisioning/retry")
@require_auth("manage:all_tenants")
def retry_onboarding_provisioning(organization_id: str):
    actor = _principal()
    actor_id = _user_id(actor)
    now = _now()
    with _session_factory()() as session:
        submission = _latest_organization_application(session, organization_id, lock=True)
        if submission is None:
            return jsonify({"error": "provisioning_not_found"}), 404
        if request.args.get("method") == "ASSISTED" and (
            submission.onboarding_method != "ASSISTED"
            or submission.tenant_id != _tenant_id(_principal())
        ):
            return jsonify({"error": "provisioning_not_found"}), 404
        requested_reference = request.args.get("application_reference")
        if requested_reference and requested_reference != submission.application_reference:
            return jsonify({"error": "provisioning_application_changed"}), 409
        if submission.application_status not in {"APPROVED", "PROVISIONING_FAILED"}:
            return jsonify({"error": "application_not_approved"}), 409
        assisted_case = _assisted_case_for_submission(session, submission, lock=True)
        if submission.onboarding_method == "ASSISTED" and (
            assisted_case is None or assisted_case.status in _ASSISTED_TERMINAL_CASE_STATES
        ):
            return jsonify({"error": "assisted_case_unavailable"}), 409
        was_provisioning_failed = (
            submission.application_status == "PROVISIONING_FAILED"
            or submission.provisioning_status == "PROVISIONING_FAILED"
        )
        job = session.query(OnboardingProvisioningJob).filter_by(
            tenant_id=submission.tenant_id,
            organization_id=organization_id,
        ).with_for_update().first()
        if job is None:
            job = OnboardingProvisioningJob(
                id=f"provision_{uuid.uuid4().hex[:20]}",
                tenant_id=submission.tenant_id,
                organization_id=organization_id,
                submission_id=submission.id,
                status="queued",
                attempt_count=0,
                idempotency_key=f"onboarding-provision:{submission.id}",
                created_at=now,
                updated_at=now,
            )
            session.add(job)
            session.flush()
        else:
            _bind_provisioning_job(job, submission, now)
        job.status = "processing"
        job.attempt_count += 1
        job.last_error_code = None
        job.updated_at = now
        submission.application_status = "APPROVED"
        submission.provisioning_status = "PROVISIONING"
        activated = _activate_workspace(session, submission, actor_id)
        if activated:
            session.commit()
            return jsonify({
                "application_status": submission.application_status,
                "provisioning_status": submission.provisioning_status,
                "attempt_count": job.attempt_count,
            }), 200
        submission.application_status = "PROVISIONING_FAILED"
        submission.provisioning_status = "PROVISIONING_FAILED"
        sync_assisted_case_stage(session, submission, case=assisted_case)
        job.status = "failed"
        job.last_error_code = "activation_requirements_pending"
        job.updated_at = now
        _record_provisioning_step(
            session,
            job,
            "organization_validation",
            "failed",
            now=now,
            step_order=1,
            error_code="activation_requirements_pending",
        )
        if not was_provisioning_failed:
            enqueue_onboarding_event_email(
                session,
                tenant_id=submission.tenant_id,
                user_id=submission.requested_by_user_id,
                organization_id=submission.organization_id,
                application_reference=submission.application_reference,
                event_type="provisioning_failed",
                event_key=f"provisioning-failed:{job.id}:{job.attempt_count}",
            )
        session.commit()
        return jsonify({
            "application_status": submission.application_status,
            "provisioning_status": submission.provisioning_status,
            "error": "activation_requirements_pending",
        }), 409


@bp.post("/admin/organizations/<organization_id>/lifecycle")
@require_auth("manage:all_tenants")
def change_tenant_lifecycle(organization_id: str):
    actor = _principal()
    actor_id = _user_id(actor)
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "invalid_lifecycle_action"}), 400
    action = str(payload.get("action") or "").strip()
    reason = str(payload.get("reason") or "").strip()
    if action not in {"suspend", "deactivate", "terminate", "reactivate"} or not reason or len(reason) > 1000:
        return jsonify({"error": "invalid_lifecycle_action"}), 400
    with _session_factory()() as session:
        organization = session.query(Organization).filter_by(
            id=organization_id,
        ).with_for_update().first()
        if organization is None:
            return jsonify({"error": "organization_not_found"}), 404
        current_status = str(organization.status or "").strip().lower()
        allowed_from = {
            "suspend": {"active"},
            "deactivate": {"active"},
            "terminate": {"active", "suspended", "deactivated"},
            "reactivate": {"suspended", "deactivated"},
        }
        if current_status not in allowed_from[action]:
            return jsonify({"error": "invalid_lifecycle_transition"}), 409

        submission = session.query(OnboardingSubmission).filter_by(
            tenant_id=organization.tenant_id,
            organization_id=organization.id,
        ).order_by(OnboardingSubmission.created_at.desc()).first()
        memberships = session.query(OrganizationMembership).filter_by(
            tenant_id=organization.tenant_id,
            organization_id=organization.id,
        ).all()
        if action == "reactivate":
            owner_membership = next(
                (
                    row for row in memberships
                    if row.user_id == organization.owner_user_id and row.active
                ),
                None,
            )
            owner = session.query(UserAccount).filter_by(
                id=organization.owner_user_id,
                tenant_id=organization.tenant_id,
            ).one_or_none() if organization.owner_user_id else None
            owner_attributes = owner.attributes if owner and isinstance(owner.attributes, dict) else {}
            if (
                owner_membership is None
                or owner is None
                or owner.status != "active"
                or owner_attributes.get("email_verified") is not True
                or owner_attributes.get("onboarding_completed") is not True
            ):
                return jsonify({"error": "reactivation_owner_not_ready"}), 409
            if submission is None or (
                submission.application_status != "ACTIVE"
                or submission.provisioning_status != "ACTIVE"
                or submission.organization_verification_status not in {"VERIFIED", "NOT_REQUIRED"}
            ):
                return jsonify({"error": "reactivation_approval_not_ready"}), 409

        status_map = {
            "suspend": "suspended",
            "deactivate": "deactivated",
            "terminate": "terminated",
            "reactivate": "active",
        }
        event_type = {
            "suspend": "suspended",
            "deactivate": "deactivated",
            "terminate": "terminated",
            "reactivate": "reactivated",
        }[action]
        if action in {"suspend", "deactivate", "terminate"}:
            try:
                for user_id in {row.user_id for row in memberships if row.active}:
                    AuthRBAC.revoke_user_access(
                        user_id,
                        organization.tenant_id,
                        reason=f"tenant {action}",
                    )
            except (AuthenticationUnavailable, SQLAlchemyError) as error:
                session.rollback()
                logger.error(
                    "Tenant lifecycle access restriction failed "
                    "(organization_id=%s error_type=%s).",
                    organization.id,
                    type(error).__name__,
                )
                return jsonify({"error": "lifecycle_access_restriction_unavailable"}), 503

        organization.status = status_map[action]
        organization.updated_at = _now()
        if action == "reactivate" and submission is not None:
            submission.application_status = "ACTIVE"
            submission.provisioning_status = "ACTIVE"
        elif action == "terminate":
            for membership in memberships:
                membership.active = False
        session.add(TenantLifecycleEvent(
            id=f"tenant_lifecycle_{uuid.uuid4().hex[:20]}",
            tenant_id=organization.tenant_id,
            organization_id=organization.id,
            submission_id=submission.id if submission else None,
            event_type=event_type,
            reason=reason,
            actor_user_id=actor_id,
            created_at=_now(),
        ))
        session.commit()
        return jsonify({
            "organization_id": organization.id,
            "status": organization.status,
        }), 200


@bp.get("/admin/verification-requests")
@require_auth("manage:all_tenants")
def list_verification_requests():
    limit = min(100, max(1, int(request.args.get("limit", "50"))))
    offset = max(0, int(request.args.get("offset", "0")))
    status = str(request.args.get("status") or "").strip().upper()
    with _session_factory()() as session:
        query = session.query(OnboardingVerificationRequest)
        if status:
            query = query.filter(OnboardingVerificationRequest.status == status)
        total = query.count()
        rows = (
            query.order_by(OnboardingVerificationRequest.requested_at.desc())
            .offset(offset)
            .limit(limit)
            .all()
        )
        return jsonify({
            "items": [{
                "id": item.id,
                "tenant_id": item.tenant_id,
                "organization_id": item.organization_id,
                "submission_id": item.submission_id,
                "status": item.status,
                "requirements": item.requirements,
                "customer_message": item.customer_message,
                "requested_at": item.requested_at.isoformat(),
                "submitted_at": item.submitted_at.isoformat() if item.submitted_at else None,
                "reviewed_at": item.reviewed_at.isoformat() if item.reviewed_at else None,
                "reviewer_user_id": item.reviewer_user_id,
            } for item in rows],
            "total": total,
            "limit": limit,
            "offset": offset,
        }), 200


@bp.post("/admin/verification-requests/<request_id>/review")
@require_auth("manage:all_tenants")
def review_verification_request(request_id: str):
    actor = _principal()
    actor_id = _user_id(actor)
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "invalid_verification_review"}), 400
    decision = str(payload.get("decision") or "").strip()
    reason = str(payload.get("reason") or "").strip()
    if decision not in {"under_review", "satisfied", "rejected"} or not reason or len(reason) > 4000:
        return jsonify({"error": "invalid_verification_review"}), 400
    with _session_factory()() as session:
        reference = session.query(
            OnboardingVerificationRequest.submission_id,
            OnboardingVerificationRequest.tenant_id,
            OnboardingVerificationRequest.organization_id,
        ).filter_by(id=request_id).first()
        if reference is None:
            return jsonify({"error": "verification_request_not_found"}), 404
        # Keep lock order identical to applicant submit: application, then request.
        submission = session.query(OnboardingSubmission).filter_by(
            id=reference.submission_id,
            tenant_id=reference.tenant_id,
            organization_id=reference.organization_id,
        ).with_for_update().first()
        if submission is None:
            return jsonify({"error": "verification_request_not_found"}), 404
        scoped_assisted = request.args.get("method") == "ASSISTED"
        if scoped_assisted and (
            not _tenant_id(actor) or submission.tenant_id != _tenant_id(actor)
            or submission.onboarding_method != "ASSISTED"
            or submission.application_reference != request.args.get("application_reference")
        ):
            return jsonify({"error": "verification_request_not_found"}), 404
        application = _latest_organization_application(session, submission.organization_id)
        verification_request = _latest_further_verification_request(session, submission, lock=True)
        if (
            application is None or application.id != submission.id
            or verification_request is None or verification_request.id != request_id
            or submission.application_status not in {"UNDER_REVIEW", "ACTION_REQUIRED"}
            or verification_request.status not in {"SUBMITTED", "UNDER_REVIEW"}
            or verification_request.submitted_at is None
        ):
            return jsonify({"error": "verification_request_not_reviewable"}), 409
        assisted_case = _assisted_case_for_submission(session, submission, lock=True)
        if submission.onboarding_method == "ASSISTED" and (
            assisted_case is None or assisted_case.status in _ASSISTED_TERMINAL_CASE_STATES
        ):
            return jsonify({"error": "assisted_case_unavailable"}), 409
        if assisted_case is not None and scoped_assisted:
            organization = session.query(Organization).filter_by(
                id=submission.organization_id, tenant_id=submission.tenant_id,
            ).first()
            if not _accepted_assisted_owner(session, submission, assisted_case, organization):
                return jsonify({"error": "assisted_application_owner_unconfirmed"}), 409
        if assisted_case is not None and actor_id in _assisted_case_preparers(session, assisted_case):
            return jsonify({"error": "reviewer_separation_of_duties"}), 409
        if decision == "satisfied":
            documents = _current_further_verification_evidence(
                session, submission, uploaded_by=verification_request.submitted_at, usable_only=True,
            )
            if _missing_further_verification_evidence(verification_request, documents):
                return jsonify({"error": "verification_evidence_changed"}), 409

        old_status = submission.application_status
        cycle = hashlib.sha256(_utc_isoformat(verification_request.submitted_at).encode()).hexdigest()[:16]
        verification_request.reviewer_user_id = actor_id
        verification_request.reviewed_at = _now()
        verification_request.status = {
            "under_review": "UNDER_REVIEW",
            "satisfied": "SATISFIED",
            "rejected": "REJECTED",
        }[decision]
        if decision == "satisfied":
            base_status = _organization_document_verification_status(session, submission)
            submission.organization_verification_status = base_status
            submission.customer_status_explanation = (
                "Further verification was accepted. Follow any other open requests in your application."
                if old_status == "ACTION_REQUIRED" else
                "Further verification was accepted. Your application remains under review."
                if base_status in {"VERIFIED", "NOT_REQUIRED"} else
                "Further verification was accepted. The required organization document review is separate."
            )
        elif decision == "rejected":
            submission.application_status = "ACTION_REQUIRED"
            submission.organization_verification_status = "REJECTED"
            submission.review_status = "action_required"
            submission.status = "needs_information"
            submission.customer_status_explanation = reason
        else:
            submission.organization_verification_status = "UNDER_REVIEW"
        submission.updated_at = _now()
        sync_assisted_case_stage(session, submission, case=assisted_case)
        key = f"verification:{verification_request.id}:{decision}:{cycle}"
        _event(
            session,
            tenant_id=submission.tenant_id,
            organization_id=submission.organization_id,
            submission_id=submission.id,
            event_type=f"verification_{decision}",
            idempotency_key=key,
            actor_user_id=actor_id,
            from_status=old_status,
            to_status=submission.application_status,
            visibility="customer",
            details={"reason": reason},
        )
        _notify(
            session,
            tenant_id=submission.tenant_id,
            user_id=submission.requested_by_user_id,
            organization_id=submission.organization_id,
            notification_type=f"verification_{decision}",
            title={
                "under_review": "Your evidence is under review",
                "satisfied": "Further verification completed",
                "rejected": "Further verification was not accepted",
            }[decision],
            message=reason,
            href="/onboarding/status",
            idempotency_key=f"verification-notify:{key}",
        )
        if decision in {"satisfied", "rejected"}:
            enqueue_onboarding_event_email(
                session,
                tenant_id=submission.tenant_id,
                user_id=submission.requested_by_user_id,
                organization_id=submission.organization_id,
                application_reference=submission.application_reference,
                event_type=(
                    "further_verification_accepted"
                    if decision == "satisfied" else "further_verification_not_accepted"
                ),
                event_key=key,
            )
        session.commit()
        return jsonify({
            "verification_request_id": verification_request.id,
            "status": verification_request.status,
            "application_status": submission.application_status,
        }), 200


@bp.get("/applications/<application_reference>/verification")
@require_auth()
def get_application_verification(application_reference: str):
    actor = _principal()
    tenant_id = _tenant_id(actor)
    user_id = _user_id(actor)
    with _session_factory()() as session:
        submission = session.query(OnboardingSubmission).filter_by(
            application_reference=application_reference,
            tenant_id=tenant_id,
            requested_by_user_id=user_id,
        ).first()
        if submission is None:
            return jsonify({"error": "application_not_found"}), 404
        verification_request = _latest_further_verification_request(session, submission)
        if verification_request is None:
            return jsonify({"error": "verification_request_not_found"}), 404
        documents = _current_further_verification_evidence(session, submission)
        usable_documents = _current_further_verification_evidence(
            session, submission,
            uploaded_after=verification_request.reviewed_at if verification_request.status == "REJECTED" else None,
            uploaded_by=verification_request.submitted_at
            if verification_request.status in {"SUBMITTED", "UNDER_REVIEW", "SATISFIED"} else None,
            usable_only=True,
        )
        return jsonify({
            "application_reference": application_reference,
            "verification_request_id": verification_request.id,
            "status": verification_request.status,
            "requirements": verification_request.requirements,
            "customer_message": verification_request.customer_message,
            "requested_at": verification_request.requested_at.isoformat(),
            "submitted_at": verification_request.submitted_at.isoformat() if verification_request.submitted_at else None,
            "reviewed_at": verification_request.reviewed_at.isoformat() if verification_request.reviewed_at else None,
            "missing_document_types": _missing_further_verification_evidence(verification_request, usable_documents),
            "documents": [{
                "id": document.id,
                "document_type": document.document_type,
                "file_name": document.file_name,
                "verification_status": document.verification_status,
                "storage_status": document.storage_status,
                "uploaded_at": document.uploaded_at.isoformat(),
            } for document in documents],
        }), 200


@bp.post("/applications/<application_reference>/verification/submit")
@require_auth()
def submit_application_verification(application_reference: str):
    actor = _principal()
    tenant_id = _tenant_id(actor)
    user_id = _user_id(actor)
    payload = request.get_json(silent=True)
    if payload is not None and not isinstance(payload, dict):
        return jsonify({"error": "invalid_verification_request"}), 400
    requested_id = (payload or {}).get("verification_request_id")
    if requested_id is not None and (
        not isinstance(requested_id, str) or re.fullmatch(r"[A-Za-z0-9._:-]{1,64}", requested_id) is None
    ):
        return jsonify({"error": "invalid_verification_request"}), 400
    with _session_factory()() as session:
        submission = session.query(OnboardingSubmission).filter_by(
            application_reference=application_reference,
            tenant_id=tenant_id,
            requested_by_user_id=user_id,
        ).with_for_update().first()
        if submission is None:
            return jsonify({"error": "application_not_found"}), 404
        application = _latest_organization_application(session, submission.organization_id)
        if (
            application is None or application.id != submission.id
            or submission.application_status != "ACTION_REQUIRED"
        ):
            return jsonify({"error": "verification_not_resubmittable"}), 409
        verification_request = _latest_further_verification_request(session, submission, lock=True)
        if verification_request is None:
            return jsonify({"error": "verification_request_not_found"}), 404
        if requested_id is not None and requested_id != verification_request.id:
            return jsonify({"error": "verification_request_changed"}), 409
        if verification_request.status not in {"REQUESTED", "REJECTED"}:
            return jsonify({"error": "verification_not_resubmittable"}), 409
        assisted_case = _assisted_case_for_submission(session, submission, lock=True)
        if submission.onboarding_method == "ASSISTED" and (
            assisted_case is None or assisted_case.status in _ASSISTED_TERMINAL_CASE_STATES
        ):
            return jsonify({"error": "assisted_case_unavailable"}), 409
        # A rejected packet cannot be resubmitted unchanged.
        retry = verification_request.status == "REJECTED"
        documents = _current_further_verification_evidence(
            session, submission,
            uploaded_after=verification_request.reviewed_at if retry else None,
            usable_only=True,
        )
        missing = _missing_further_verification_evidence(verification_request, documents)
        if missing:
            return jsonify({
                "error": "verification_evidence_required",
                "missing_document_types": missing,
            }), 400
        verification_request.status = "SUBMITTED"
        verification_request.submitted_at = _now()
        cycle = hashlib.sha256(_utc_isoformat(verification_request.submitted_at).encode()).hexdigest()[:16]
        submission.application_status = "UNDER_REVIEW"
        submission.organization_verification_status = "UNDER_REVIEW"
        submission.review_status = "under_review"
        submission.status = "submitted"
        submission.customer_status_explanation = "Further verification evidence was submitted and is under review."
        submission.updated_at = _now()
        sync_assisted_case_stage(session, submission, case=assisted_case)
        _event(
            session,
            tenant_id=tenant_id,
            organization_id=submission.organization_id,
            submission_id=submission.id,
            event_type="verification_evidence_submitted",
            idempotency_key=f"verification-evidence-submitted:{verification_request.id}:{cycle}",
            actor_user_id=user_id,
            from_status="ACTION_REQUIRED",
            to_status="UNDER_REVIEW",
            visibility="customer",
        )
        _notify(
            session,
            tenant_id=tenant_id,
            user_id=user_id,
            organization_id=submission.organization_id,
            notification_type="verification_evidence_submitted",
            title="Further verification evidence submitted",
            message="Your evidence was submitted for administrative review.",
            href="/onboarding/status",
            idempotency_key=f"verification-evidence-notify:{verification_request.id}:{cycle}",
        )
        session.commit()
        return jsonify({
            "application_reference": application_reference,
            "verification_request_id": verification_request.id,
            "status": "SUBMITTED",
        }), 202


@bp.get("/admin/appeals")
@require_auth("manage:all_tenants")
def list_application_appeals():
    limit = min(100, max(1, int(request.args.get("limit", "50"))))
    offset = max(0, int(request.args.get("offset", "0")))
    with _session_factory()() as session:
        query = session.query(OnboardingAppeal)
        status = str(request.args.get("status") or "").strip().upper()
        if status:
            query = query.filter(OnboardingAppeal.status == status)
        total = query.count()
        items = query.order_by(OnboardingAppeal.submitted_at.desc()).offset(offset).limit(limit).all()
        return jsonify({
            "items": [{
                "appeal_id": item.id,
                "tenant_id": item.tenant_id,
                "organization_id": item.organization_id,
                "original_submission_id": item.original_submission_id,
                "status": item.status,
                "explanation": item.explanation,
                "submitted_at": item.submitted_at.isoformat(),
                "assigned_reviewer_id": item.assigned_reviewer_id,
                "decision_reason": item.decision_reason,
                "decided_at": item.decided_at.isoformat() if item.decided_at else None,
            } for item in items],
            "total": total,
        }), 200


@bp.post("/admin/appeals/<appeal_id>/review")
@require_auth("manage:all_tenants")
def review_application_appeal(appeal_id: str):
    actor = _principal()
    actor_id = _user_id(actor)
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "invalid_appeal_review"}), 400
    decision = str(payload.get("decision") or "").strip()
    reason = str(payload.get("reason") or "").strip()
    if decision not in {"under_review", "upheld", "overturned", "closed"} or not reason or len(reason) > 4000:
        return jsonify({"error": "invalid_appeal_review"}), 400
    with _session_factory()() as session:
        appeal = session.query(OnboardingAppeal).filter_by(id=appeal_id).with_for_update().first()
        if appeal is None:
            return jsonify({"error": "appeal_not_found"}), 404
        if appeal.status not in {"SUBMITTED", "UNDER_REVIEW"}:
            return jsonify({"error": "appeal_not_reviewable"}), 409
        if decision == "under_review":
            appeal.status = "UNDER_REVIEW"
            appeal.assigned_reviewer_id = actor_id
        else:
            appeal.status = {
                "upheld": "UPHELD",
                "overturned": "OVERTURNED",
                "closed": "CLOSED",
            }[decision]
            appeal.decision_reason = reason
            appeal.decided_by_user_id = actor_id
            appeal.decided_at = _now()
            submission = session.query(OnboardingSubmission).filter_by(
                id=appeal.original_submission_id,
                tenant_id=appeal.tenant_id,
            ).with_for_update().first()
            if submission is not None and decision == "overturned":
                current = _latest_organization_application(session, submission.organization_id)
                if current is None or current.id != submission.id or submission.application_status != "REJECTED":
                    return jsonify({"error": "application_not_reviewable"}), 409
                assisted_case = _assisted_case_for_submission(session, submission, lock=True)
                if submission.onboarding_method == "ASSISTED" and (
                    assisted_case is None or assisted_case.status in {"closed", "cancelled", "active", "withdrawn"}
                ):
                    return jsonify({"error": "assisted_case_unavailable"}), 409
                submission.application_status = "UNDER_REVIEW"
                submission.review_status = "under_review"
                submission.status = "submitted"
                submission.customer_status_explanation = "The appeal outcome requires a further application review."
                submission.updated_at = _now()
                sync_assisted_case_stage(session, submission, case=assisted_case)
                organization = session.query(Organization).filter_by(
                    id=submission.organization_id,
                    tenant_id=submission.tenant_id,
                ).first()
                if organization is not None:
                    organization.status = "draft"
                    organization.updated_at = _now()
        session.commit()
        return jsonify({"appeal_id": appeal.id, "status": appeal.status}), 200



@bp.get("/memberships")
@require_auth()
def list_active_onboarding_memberships():
    actor = _principal()
    tenant_id = _tenant_id(actor)
    user_id = _user_id(actor)
    with _session_factory()() as session:
        memberships = session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id,
            user_id=user_id,
            active=True,
        ).all()
        items = []
        for membership in memberships:
            organization = session.query(Organization).filter_by(
                id=membership.organization_id,
                tenant_id=tenant_id,
            ).first()
            if workspace_has_confirmed_activation(session, organization):
                items.append({
                    "organization_id": organization.id,
                    "organization_name": organization.name,
                    "role": membership.role,
                })
        return jsonify({"memberships": items}), 200


@bp.post("/memberships/select")
@require_auth()
def select_onboarding_membership():
    actor = _principal()
    tenant_id = _tenant_id(actor)
    user_id = _user_id(actor)
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "invalid_membership_selection"}), 400
    organization_id = str(payload.get("organization_id") or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", organization_id):
        return jsonify({"error": "invalid_membership_selection"}), 400
    with _session_factory()() as session:
        membership = session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            user_id=user_id,
            active=True,
        ).first()
        organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).first()
        if membership is None or not workspace_has_confirmed_activation(session, organization):
            return jsonify({"error": "membership_not_available"}), 403
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).first()
        if account is None:
            return jsonify({"error": "account_not_found"}), 404
        attributes = dict(account.attributes or {})
        attributes["organization_id"] = organization_id
        account.attributes = attributes
        session.commit()
        return jsonify({
            "organization_id": organization_id,
            "organization_name": organization.name,
            "role": membership.role,
        }), 200


@bp.get("/access-resolution")
@require_auth()
def resolve_onboarding_access():
    actor = _principal()
    tenant_id = _tenant_id(actor)
    user_id = _user_id(actor)
    with _session_factory()() as session:
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).first()
        if account is None:
            return jsonify({"error": "account_not_found", "destination": "account-setup"}), 404
        if account.status in {"disabled", "suspended", "deactivated", "deleted"}:
            return jsonify({
                "destination": "account_disabled",
                "code": f"ACCOUNT_{str(account.status).upper()}",
            }), 200
        attributes = dict(account.attributes or {})
        if attributes.get("account_disabled", False) or getattr(account, "status", None) == "disabled":
            return jsonify({
                "destination": "account_disabled",
                "code": "ACCOUNT_DISABLED",
            }), 200
        if not attributes.get("email_verified", False):
            return jsonify({
                "destination": "email_verification",
                "code": "EMAIL_UNVERIFIED",
            }), 200
        if attributes.get("pending_signup_invitation_id"):
            return jsonify({"destination": "accept_invite", "code": "INVITATION_ACCEPTANCE_REQUIRED"}), 200
        if AuthRBAC.check_permission(actor, "manage:all_tenants"):
            return jsonify({"destination": "dashboard", "code": "PLATFORM_ADMIN"}), 200

        active_memberships = session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id,
            user_id=user_id,
            active=True,
        ).all()
        if len(active_memberships) > 1 and not str(attributes.get("organization_id") or "").strip():
            return jsonify({
                "destination": "tenant_selection",
                "code": "MULTIPLE_ACTIVE_TENANTS",
                "organization_ids": [row.organization_id for row in active_memberships],
            }), 200

        organization_id = str(attributes.get("organization_id") or "").strip()
        membership = None
        organization = None
        submission = None
        active_memberships = session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id,
            user_id=user_id,
            active=True,
        ).all()
        if not organization_id and len(active_memberships) == 1:
            organization_id = str(active_memberships[0].organization_id or "").strip()
        if not organization_id:
            latest_submission = session.query(OnboardingSubmission).filter_by(
                tenant_id=tenant_id,
                requested_by_user_id=user_id,
            ).order_by(OnboardingSubmission.created_at.desc()).first()
            if latest_submission is not None:
                organization_id = str(latest_submission.organization_id or "").strip()
        active_organization_ids = {
            row.organization_id for row in active_memberships
            if session.query(Organization.status).filter_by(
                id=row.organization_id,
                tenant_id=tenant_id,
            ).scalar() == "active"
        }
        if len(active_organization_ids) > 1 and organization_id not in active_organization_ids:
            return jsonify({
                "destination": "tenant_selection",
                "code": "MULTIPLE_ACTIVE_TENANTS",
                "tenant_ids": sorted(active_organization_ids),
            }), 200
        if organization_id:
            organization = session.query(Organization).filter_by(
                id=organization_id,
                tenant_id=tenant_id,
            ).first()
            membership = session.query(OrganizationMembership).filter_by(
                tenant_id=tenant_id,
                organization_id=organization_id,
                user_id=user_id,
            ).first()
            submission = session.query(OnboardingSubmission).filter_by(
                tenant_id=tenant_id,
                organization_id=organization_id,
            ).order_by(OnboardingSubmission.created_at.desc()).first()

        if membership is not None and not membership.active:
            return jsonify({"destination": "membership_revoked", "code": "MEMBERSHIP_REVOKED"}), 200
        if organization is not None and organization.status in {"suspended", "deactivated", "terminated"}:
            return jsonify({
                "destination": "suspended_tenant",
                "code": f"TENANT_{organization.status.upper()}",
            }), 200
        if organization is not None and membership is not None and membership.active:
            activated = workspace_has_confirmed_activation(session, organization)
            if activated:
                code = "ACTIVE_MEMBERSHIP" if organization.owner_user_id != user_id else (
                    "ACTIVE" if submission is not None and submission.application_status == "ACTIVE"
                    else "ACTIVE_LEGACY_APPROVAL"
                )
                return jsonify({"destination": "dashboard", "code": code}), 200
            if organization.owner_user_id != user_id:
                return jsonify({
                    "destination": "pending_admin_approval",
                    "code": "INVITED_WORKSPACE_PENDING",
                }), 200
        if submission is not None:
            status = submission.application_status
            appeal = session.query(OnboardingAppeal).filter_by(
                tenant_id=tenant_id,
                original_submission_id=submission.id,
            ).order_by(OnboardingAppeal.submitted_at.desc()).first()
            if appeal is not None and appeal.status in {"SUBMITTED", "UNDER_REVIEW"}:
                return jsonify({
                    "destination": "appeal_pending",
                    "code": appeal.status,
                    "appeal_id": appeal.id,
                }), 200
            if status in {"SUBMITTED", "UNDER_REVIEW", "PROVISIONING"}:
                return jsonify({"destination": "application_status", "code": status}), 200
            if status == "ACTION_REQUIRED":
                verification_request = _latest_further_verification_request(session, submission)
                if (
                    verification_request is not None
                    and verification_request.status in {"REQUESTED", "SUBMITTED", "UNDER_REVIEW", "REJECTED"}
                ):
                    return jsonify({
                        "destination": "further_verification",
                        "code": verification_request.status,
                        "verification_request_id": verification_request.id,
                    }), 200
                if submission.organization_verification_status == "ACTION_REQUIRED":
                    return jsonify({
                        "destination": "further_verification",
                        "code": "FURTHER_VERIFICATION",
                    }), 200
                return jsonify({"destination": "changes_requested", "code": status}), 200
            if status == "REJECTED":
                decision = session.query(OnboardingApplicationDecision).filter_by(
                    tenant_id=tenant_id,
                    submission_id=submission.id,
                    decision="reject",
                ).order_by(OnboardingApplicationDecision.decided_at.desc()).first()
                return jsonify({
                    "destination": "rejected_application",
                    "code": status,
                    "reapplication_allowed": bool(decision and decision.reapplication_allowed),
                    "appeal_allowed": bool(decision and decision.appeal_allowed),
                    "appeal_deadline": decision.appeal_deadline.isoformat() if decision and decision.appeal_deadline else None,
                    "customer_reason": decision.customer_reason if decision else submission.customer_status_explanation,
                }), 200
            if status == "APPROVED":
                return jsonify({"destination": "activation_status", "code": status}), 200
            if status == "PROVISIONING_FAILED":
                return jsonify({"destination": "activation_status", "code": status}), 200
            if status == "ACTIVE":
                return jsonify({
                    "destination": "activation_status",
                    "code": "WORKSPACE_ACTIVATION_PENDING",
                }), 200
        if not attributes.get("onboarding_completed", False):
            return jsonify({"destination": "onboarding", "code": "ONBOARDING_INCOMPLETE"}), 200
        if organization is None:
            return jsonify({"destination": "account_setup", "code": "NO_MEMBERSHIP"}), 200
        if organization.status != "active":
            return jsonify({
                "destination": "pending_admin_approval",
                "code": "ADMIN_APPROVAL_REQUIRED",
            }), 200
        if membership is None or not membership.active:
            return jsonify({"destination": "membership_revoked", "code": "MEMBERSHIP_REVOKED"}), 200
        return jsonify({
            "destination": "pending_admin_approval",
            "code": "ADMIN_APPROVAL_REQUIRED",
        }), 200


@bp.post("/applications/<application_reference>/reapply")
@require_auth()
def reapply_for_onboarding(application_reference: str):
    actor = _principal()
    tenant_id = _tenant_id(actor)
    user_id = _user_id(actor)
    now = _now()
    with _session_factory()() as session:
        previous = session.query(OnboardingSubmission).filter_by(
            application_reference=application_reference,
            tenant_id=tenant_id,
            requested_by_user_id=user_id,
        ).with_for_update().first()
        if previous is None:
            return jsonify({"error": "application_not_found"}), 404
        if previous.application_status != "REJECTED":
            return jsonify({"error": "reapplication_not_allowed"}), 409
        decision = session.query(OnboardingApplicationDecision).filter_by(
            tenant_id=tenant_id,
            submission_id=previous.id,
            decision="reject",
        ).order_by(OnboardingApplicationDecision.decided_at.desc()).first()
        if decision is None or not decision.reapplication_allowed:
            return jsonify({"error": "reapplication_not_allowed"}), 409
        existing = session.query(OnboardingReapplication).filter_by(
            tenant_id=tenant_id,
            previous_submission_id=previous.id,
        ).first()
        if existing is not None:
            return jsonify({"error": "reapplication_already_started"}), 409
        organization = session.query(Organization).filter_by(
            id=previous.organization_id,
            tenant_id=tenant_id,
        ).with_for_update().first()
        if organization is None:
            return jsonify({"error": "application_not_found"}), 404
        if organization.owner_user_id != user_id:
            return jsonify({"error": "application_not_found"}), 404
        current = _latest_organization_application(session, organization.id)
        if current is None or current.id != previous.id:
            return jsonify({"error": "reapplication_not_allowed"}), 409
        assisted_case = _assisted_case_for_submission(session, previous, lock=True)
        if previous.onboarding_method == "ASSISTED":
            if assisted_case is None or assisted_case.status in {"closed", "cancelled", "active", "withdrawn"}:
                return jsonify({"error": "assisted_case_unavailable"}), 409
            assisted_case.status = "in_progress"
            assisted_case.updated_at = now

        new_reference = f"PG-{now:%Y%m%d}-{uuid.uuid4().hex[:12].upper()}"
        new_id = f"onboard_submission_{uuid.uuid4().hex[:20]}"
        workflow_id = f"approval_{uuid.uuid4().hex[:16]}"
        workflow = OrganizationApproval(
            id=workflow_id,
            tenant_id=tenant_id,
            organization_id=organization.id,
            request_type="onboarding_reapplication",
            requested_by=user_id,
            status="pending",
            reason="Reapplication awaiting onboarding completion.",
            approval_metadata={
                "application_reference": new_reference,
                "submission_id": new_id,
                "previous_application_reference": application_reference,
            },
            created_at=now,
        )
        session.add(workflow)
        new_submission = OnboardingSubmission(
            id=new_id,
            tenant_id=tenant_id,
            organization_id=organization.id,
            requested_by_user_id=user_id,
            application_reference=new_reference,
            onboarding_method=previous.onboarding_method,
            application_status="DRAFT",
            current_step="welcome",
            organization_verification_status="NOT_STARTED",
            provisioning_status="NOT_STARTED",
            integration_status="NOT_CONFIGURED",
            assigned_reviewer_id=None,
            review_status="pending",
            customer_status_explanation="Start a new application after the previous rejection.",
            invitation_id=previous.invitation_id,
            assisted_case_id=previous.assisted_case_id,
            metadata_json={"previous_application_reference": application_reference},
            activation_workflow_id=workflow_id,
            idempotency_key=f"reapplication:{uuid.uuid4().hex}",
            status="queued",
            submitted_at=None,
            created_at=now,
            updated_at=now,
        )
        session.add(new_submission)
        session.flush()
        session.add(OnboardingReapplication(
            id=f"onboard_reapplication_{uuid.uuid4().hex[:20]}",
            tenant_id=tenant_id,
            organization_id=organization.id,
            previous_submission_id=previous.id,
            new_submission_id=new_submission.id,
            requested_by_user_id=user_id,
            policy_snapshot=(
                '{"reapplication_allowed":true,'
                '"previous_application":'
                f'"{application_reference}"}}'
            ),
            created_at=now,
        ))
        organization.status = "draft"
        organization.updated_at = now
        membership = session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id,
            organization_id=organization.id,
            user_id=user_id,
        ).first()
        if membership is None:
            session.add(OrganizationMembership(
                id=f"member_{uuid.uuid4().hex[:12]}",
                tenant_id=tenant_id,
                user_id=user_id,
                organization_id=organization.id,
                role="owner",
                active=True,
                created_at=now,
            ))
        else:
            membership.role = "owner"
            membership.active = True
        session.commit()
        return jsonify({
            "application_reference": new_reference,
            "status": "DRAFT",
        }), 201


@bp.post("/applications/<application_reference>/appeal")
@require_auth()
def submit_application_appeal(application_reference: str):
    actor = _principal()
    tenant_id = _tenant_id(actor)
    user_id = _user_id(actor)
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "invalid_appeal"}), 400
    explanation = str(payload.get("explanation") or "").strip()
    evidence = payload.get("evidence") or []
    if not explanation or len(explanation) > 4000 or not isinstance(evidence, list) or len(evidence) > 20:
        return jsonify({"error": "invalid_appeal"}), 400
    with _session_factory()() as session:
        submission = session.query(OnboardingSubmission).filter_by(
            application_reference=application_reference,
            tenant_id=tenant_id,
            requested_by_user_id=user_id,
        ).with_for_update().first()
        if submission is None or submission.application_status != "REJECTED":
            return jsonify({"error": "appeal_not_available"}), 409
        decision = session.query(OnboardingApplicationDecision).filter_by(
            tenant_id=tenant_id,
            submission_id=submission.id,
            decision="reject",
        ).order_by(OnboardingApplicationDecision.decided_at.desc()).first()
        if decision is None or not decision.appeal_allowed:
            return jsonify({"error": "appeal_not_available"}), 409
        if decision.appeal_deadline:
            deadline = decision.appeal_deadline
            if deadline.tzinfo is None:
                deadline = deadline.replace(tzinfo=timezone.utc)
            if deadline < _now():
                return jsonify({"error": "appeal_deadline_passed"}), 409
        existing = session.query(OnboardingAppeal).filter_by(
            tenant_id=tenant_id,
            original_submission_id=submission.id,
        ).first()
        if existing is not None:
            return jsonify({"error": "appeal_already_submitted"}), 409
        appeal = OnboardingAppeal(
            id=f"onboard_appeal_{uuid.uuid4().hex[:20]}",
            tenant_id=tenant_id,
            organization_id=submission.organization_id,
            original_submission_id=submission.id,
            status="SUBMITTED",
            explanation=explanation,
            evidence=evidence,
            submitted_by_user_id=user_id,
            submitted_at=_now(),
        )
        session.add(appeal)
        _event(
            session,
            tenant_id=tenant_id,
            organization_id=submission.organization_id,
            submission_id=submission.id,
            event_type="application_appeal_submitted",
            idempotency_key=f"application-appeal:{submission.id}",
            actor_user_id=user_id,
            from_status="REJECTED",
            to_status="REJECTED",
            visibility="customer",
            details={"appeal_id": appeal.id},
        )
        session.commit()
        return jsonify({
            "appeal_id": appeal.id,
            "status": appeal.status,
        }), 201


@bp.get("/applications/<application_reference>/appeal")
@require_auth()
def get_application_appeal(application_reference: str):
    actor = _principal()
    tenant_id = _tenant_id(actor)
    user_id = _user_id(actor)
    with _session_factory()() as session:
        submission = session.query(OnboardingSubmission).filter_by(
            application_reference=application_reference,
            tenant_id=tenant_id,
            requested_by_user_id=user_id,
        ).first()
        if submission is None:
            return jsonify({"error": "application_not_found"}), 404
        appeal = session.query(OnboardingAppeal).filter_by(
            tenant_id=tenant_id,
            original_submission_id=submission.id,
        ).first()
        if appeal is None:
            return jsonify({"error": "appeal_not_found"}), 404
        return jsonify({
            "appeal_id": appeal.id,
            "status": appeal.status,
            "explanation": appeal.explanation,
            "submitted_at": appeal.submitted_at.isoformat(),
            "decision_reason": appeal.decision_reason,
            "decided_at": appeal.decided_at.isoformat() if appeal.decided_at else None,
        }), 200


@bp.post("/applications/<application_reference>/withdraw")
@require_auth()
def withdraw_self_service_application(application_reference: str):
    actor = _principal()
    tenant_id = _tenant_id(actor)
    user_id = _user_id(actor)
    with _session_factory()() as session:
        submission = session.query(OnboardingSubmission).filter_by(
            application_reference=application_reference,
            tenant_id=tenant_id,
            requested_by_user_id=user_id,
        ).with_for_update().first()
        if submission is None:
            return jsonify({"error": "application_not_found"}), 404
        current = _latest_organization_application(session, submission.organization_id)
        if current is None or current.id != submission.id or submission.application_status not in {
            "DRAFT", "IN_PROGRESS", "SUBMITTED", "UNDER_REVIEW", "ACTION_REQUIRED",
        }:
            return jsonify({"error": "application_not_withdrawable"}), 409
        assisted_case = _assisted_case_for_submission(session, submission, lock=True)
        if submission.onboarding_method == "ASSISTED" and (
            assisted_case is None or assisted_case.status in _ASSISTED_TERMINAL_CASE_STATES
        ):
            return jsonify({"error": "assisted_case_unavailable"}), 409
        old_status = submission.application_status
        submission.application_status = "WITHDRAWN"
        submission.review_status = "withdrawn"
        submission.updated_at = _now()
        sync_assisted_case_stage(session, submission, case=assisted_case)
        organization = session.query(Organization).filter_by(
            id=submission.organization_id,
            tenant_id=tenant_id,
        ).with_for_update().first()
        if organization is not None:
            organization.status = "withdrawn"
            organization.updated_at = _now()
        _event(
            session,
            tenant_id=tenant_id,
            organization_id=submission.organization_id,
            submission_id=submission.id,
            event_type="application_withdrawn",
            idempotency_key=f"application-withdrawn:{submission.id}",
            actor_user_id=user_id,
            from_status=old_status,
            to_status="WITHDRAWN",
            visibility="customer",
        )
        enqueue_onboarding_event_email(
            session,
            tenant_id=tenant_id,
            user_id=user_id,
            organization_id=submission.organization_id,
            application_reference=submission.application_reference,
            event_type="application_withdrawn",
            event_key=f"application-withdrawn:{submission.id}",
        )
        session.commit()
        return jsonify({
            "application_reference": submission.application_reference,
            "status": submission.application_status,
        }), 200


@bp.get("/notifications")
@require_auth()
def list_onboarding_notifications():
    actor = _principal()
    try:
        limit = min(100, max(1, int(request.args.get("limit", "30"))))
        offset = max(0, int(request.args.get("offset", "0")))
    except ValueError:
        return jsonify({"error": "invalid_pagination"}), 400
    with _session_factory()() as session:
        query = session.query(OnboardingInAppNotification).filter_by(
            tenant_id=_tenant_id(actor),
            user_id=_user_id(actor),
        )
        items = query.order_by(OnboardingInAppNotification.created_at.desc()).offset(offset).limit(limit).all()
        return jsonify({"items": [{
            "id": item.id,
            "type": item.notification_type,
            "title": item.title,
            "message": item.message,
            "href": item.href,
            "created_at": item.created_at.isoformat(),
            "read_at": item.read_at.isoformat() if item.read_at else None,
        } for item in items]}), 200


@bp.get("/notifications/unread-count")
@require_auth()
def unread_onboarding_notifications():
    actor = _principal()
    with _session_factory()() as session:
        count = session.query(OnboardingInAppNotification).filter_by(
            tenant_id=_tenant_id(actor),
            user_id=_user_id(actor),
        ).filter(OnboardingInAppNotification.read_at.is_(None)).count()
        return jsonify({"unread_count": count}), 200


@bp.post("/notifications/read-all")
@require_auth()
def read_all_onboarding_notifications():
    actor = _principal()
    now = _now()
    with _session_factory()() as session:
        updated = session.query(OnboardingInAppNotification).filter_by(
            tenant_id=_tenant_id(actor),
            user_id=_user_id(actor),
        ).filter(OnboardingInAppNotification.read_at.is_(None)).update(
            {OnboardingInAppNotification.read_at: now},
            synchronize_session=False,
        )
        session.commit()
        return jsonify({"updated": updated, "read_at": now.isoformat()}), 200


@bp.post("/notifications/<notification_id>/read")
@require_auth()
def mark_onboarding_notification_read(notification_id: str):
    actor = _principal()
    with _session_factory()() as session:
        notification = session.query(OnboardingInAppNotification).filter_by(
            id=notification_id,
            tenant_id=_tenant_id(actor),
            user_id=_user_id(actor),
        ).with_for_update().first()
        if notification is None:
            return jsonify({"error": "notification_not_found"}), 404
        if notification.read_at is None:
            notification.read_at = _now()
            session.commit()
        return jsonify({"id": notification.id, "read_at": notification.read_at.isoformat()}), 200
