from __future__ import annotations

import hashlib
import json
import json
import logging
import os
import re
import secrets
import uuid
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlparse
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from communications.urls import app_url, public_url
from flask import Blueprint, Flask, current_app, g, has_app_context, jsonify, request
from sqlalchemy import and_, func, or_
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm.attributes import flag_modified

from pesaguard.modules.identity.auth_rbac import (
    AuthenticationUnavailable,
    AuthRBAC,
    _workspace_approval_code,
    get_current_user,
    require_auth,
)
from pesaguard.modules.identity.tenant_bootstrap import new_account_tenant_id
from pesaguard.modules.onboarding.formal_review import (
    applicant_status_during_delivery,
    formal_review_eligible,
    pending_applicant_submission_delivery,
)
from pesaguard_backend_pipeline.data_protection import decrypt_value, encrypt_value
from pesaguard_backend_pipeline.onboarding_roles import (
    ASSISTED_ONBOARDING_REPRESENTATIVE_ROLES,
)
from pesaguard_backend_pipeline.models import (
    AuditEvent,
    AssistedOnboardingCase,
    AssistedOnboardingRequest,
    AssistedOnboardingRequestEvent,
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
    OnboardingSubmissionRevision,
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
_SESSION_FACTORY_EXTENSION = "pesaguard.onboarding.session_factory"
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
MAX_PROVISIONING_ATTEMPTS = 5
MAX_CASE_DETAILS_BYTES = 64 * 1024
ONBOARDING_EVIDENCE_TYPES = frozenset({
    "certificate_of_incorporation",
    "memorandum_articles",
    "beneficial_ownership_disclosure",
    "kra_pin_certificate",
    "authorized_signatory_id",
    "authorization_letter",
    "mpesa_account_proof",
    "bank_settlement_proof",
    "regulatory_license",
})
ADMIN_APPLICATION_REVIEW_FIELDS = frozenset({
    "organization_name",
    "organization_description",
    "legal_registered_name",
    "organization_type",
    "organization_type_other",
    "industry",
    "industry_other",
    "registration_status",
    "registration_number",
    "incorporation_date",
    "registration_country",
    "registration_authority",
    "tax_identifier",
    "employee_count",
    "branch_count",
    "business_size",
    "finance_user_count",
    "country",
    "region",
    "city",
    "physical_address",
    "postal_address",
    "postal_code",
    "business_email",
    "contact_phone",
    "business_website",
    "primary_contact_name",
    "primary_contact_title",
    "primary_contact_email",
    "primary_contact_phone",
    "preferred_display_name",
    "workspace_name",
    "workspace_slug",
    "default_currency",
    "time_zone",
    "use_cases",
    "verification_people",
    "ownership_records",
    "authorized_representatives",
    "submitter_is_director",
    "license_sector",
    "payment_source",
    "record_source",
    "selected_source_ids",
    "selected_service_ids",
    "monthly_volume",
})
ADMIN_APPLICATION_NESTED_FIELDS = {
    "verification_people": frozenset({
        "name", "role", "id_type", "id_number", "email", "phone",
    }),
    "ownership_records": frozenset({
        "id", "owner_type", "name", "relationship", "percentage",
        "voting_rights", "control_basis", "directness", "parent_entity",
        "country", "evidence",
    }),
    "authorized_representatives": frozenset({
        "id", "name", "role", "email", "phone", "permissions", "authority_basis",
    }),
}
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


def configure_onboarding_session_factory(
    app: Flask,
    session_factory: Callable[[], Any],
) -> None:
    """Bind the host application's database session factory to onboarding routes."""
    app.extensions[_SESSION_FACTORY_EXTENSION] = session_factory


def _session_factory() -> Callable[[], Any]:
    if not has_app_context():
        raise RuntimeError("Onboarding database access requires an application context")
    session_factory = current_app.extensions.get(_SESSION_FACTORY_EXTENSION)
    if not callable(session_factory):
        raise RuntimeError("Onboarding database session factory is not configured")
    return session_factory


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


def _next_provisioning_step_attempt(session, job: OnboardingProvisioningJob) -> int:
    """Allocate a job-wide evidence number while holding the provisioning job lock."""
    last_attempt = session.query(func.max(OnboardingProvisioningStep.attempt_number)).filter(
        OnboardingProvisioningStep.tenant_id == job.tenant_id,
        OnboardingProvisioningStep.job_id == job.id,
    ).scalar()
    return (last_attempt or 0) + 1


def _record_provisioning_step(
    session,
    job: OnboardingProvisioningJob,
    step_key: str,
    status: str,
    *,
    attempt_number: int,
    now: datetime,
    step_order: int,
    error_code: str | None = None,
) -> None:
    step = session.query(OnboardingProvisioningStep).filter_by(
        tenant_id=job.tenant_id,
        job_id=job.id,
        attempt_number=attempt_number,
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
        attempt_number=attempt_number,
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
) -> Any:
    from pesaguard_backend_pipeline.communications.mailer import send_team_invite_email
    return send_team_invite_email(
        to=email,
        invitation_id=invitation_id,
        organization_id=organization_id,
        workspace_name=organization_name,
        invited_by=inviter,
        role=role,
        invite_url=app_url("/accept-invite", query={"token": token}),
        expires_in_days=7,
    )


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
    invitation_role: str = "owner",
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
    if invitation_role not in {"owner", "analyst", "auditor"}:
        raise ValueError("invalid invitation role")
    invitation = OrganizationInvitation(
        id=f"invite_{uuid.uuid4().hex[:16]}",
        tenant_id=tenant_id,
        organization_id=organization.id,
        email=email,
        role=invitation_role,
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
    from pesaguard.workers.notifications.delivery_capabilities import (
        create_invitation_issuance_capability,
    )

    create_invitation_issuance_capability(session, invitation, token)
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


def _record_assisted_request_invitation_event(
    session,
    invitation: OrganizationInvitation,
    *,
    event_type: str,
    actor_user_id: str | None,
    details: dict[str, Any] | None = None,
    idempotency_suffix: str | None = None,
) -> None:
    if not invitation.assisted_case_id:
        return
    case = session.query(AssistedOnboardingCase).filter_by(
        id=invitation.assisted_case_id,
        tenant_id=invitation.tenant_id,
    ).one_or_none()
    if case is None or not case.source_request_id:
        return
    event_key = f"invitation-{event_type}:{invitation.id}:{idempotency_suffix or event_type}"
    if session.query(AssistedOnboardingRequestEvent.id).filter_by(
        request_id=case.source_request_id,
        idempotency_key=event_key,
    ).first():
        return
    session.add(AssistedOnboardingRequestEvent(
        id=f"assisted_request_event_{uuid.uuid4().hex[:24]}",
        request_id=case.source_request_id,
        event_type=event_type,
        actor_user_id=actor_user_id,
        details={"invitation_id": invitation.id, **(details or {})},
        idempotency_key=event_key,
        created_at=_now(),
    ))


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
        metadata={"method": onboarding_method, "invitation_id": invitation.id},
        activation_workflow_id=workflow.id,
        idempotency_key=f"invited-onboarding:{invitation.id}",
        status="queued",
        created_at=now,
        updated_at=now,
    )
    session.add(submission)
    session.flush()
    return submission


def _enqueue_workspace_activation_email(
    session,
    *,
    organization: Organization,
    owner: UserAccount,
    event_timestamp: datetime | str | None = None,
) -> bool:
    attributes = owner.attributes if isinstance(owner.attributes, dict) else {}
    recipient = str(owner.email or "").strip().lower()
    if attributes.get("email_verified") is not True:
        logger.error(
            "Workspace activation email not queued (user_id=%s, reason=email_not_verified).",
            owner.id,
        )
        return False
    if not recipient:
        logger.error(
            "Workspace activation email not queued (user_id=%s, reason=missing_recipient).",
            owner.id,
        )
        return False

    prior_notification = attributes.get("onboarding_notification")
    if isinstance(prior_notification, dict) and prior_notification.get("status") == "accepted":
        return True

    tenant_id = organization.tenant_id
    if _activation_email_notification(
        session,
        tenant_id=tenant_id,
        organization=organization,
        owner=owner,
    ) is not None:
        return True

    from communications.email_catalog import queue_catalog_email_for_account

    activation_timestamp = event_timestamp or _activation_event_timestamp(organization)
    notification = queue_catalog_email_for_account(
        session,
        key="organization_provisioned_successfully",
        tenant_id=tenant_id,
        account=owner,
        event_id=organization.id,
        event_timestamp=activation_timestamp,
        idempotency_key=_activation_email_idempotency_key(organization, owner),
        template_variables={"event_timezone": "Africa/Nairobi"},
        details={
            "organization_name": organization.name,
            "organization_id": organization.id,
            "workspace_activation_status": organization.status.upper(),
            "provisioning_completion_timestamp": activation_timestamp,
            "primary_organization_administrator": owner.username,
            "sign_in_url": app_url("/dashboard"),
            "initial_setup_instructions": ("Sign in, review workspace settings, and invite authorized team members."),
            "user_member_management_guidance": (
                "Invite only people who need access and assign the least-privileged role."
            ),
            "integration_configuration_status": (
                "Review integration settings; workspace activation does not confirm a provider connection."
            ),
            "documentation_link": public_url("/assistance/faq"),
        },
    )
    return notification is not None


def _activation_email_idempotency_key(
    organization: Organization,
    owner: UserAccount,
) -> str:
    return f"workspace-activated/{owner.id}/{organization.id}"


def _activation_email_catalog_idempotency_key(
    tenant_id: str,
    organization: Organization,
    owner: UserAccount,
) -> str:
    recipient = str(owner.email or "").strip().lower()
    digest = hashlib.sha256(
        f"{tenant_id.strip()}:organization_provisioned_successfully:{organization.id}:{recipient}".encode("utf-8")
    ).hexdigest()
    return f"email-catalog:{digest}"


def _activation_email_notification(
    session,
    *,
    tenant_id: str,
    organization: Organization,
    owner: UserAccount,
):
    from communications.models import CommunicationNotification

    notification = (
        session.query(CommunicationNotification)
        .filter(
            CommunicationNotification.tenant_id == tenant_id,
            CommunicationNotification.idempotency_key
            == _activation_email_idempotency_key(organization, owner),
            CommunicationNotification.template_id.in_(
                (
                    "email.catalog.organization_provisioned_successfully",
                    "onboarding.workspace_activated",
                )
            ),
        )
        .one_or_none()
    )
    if notification is not None:
        return notification
    notification = (
        session.query(CommunicationNotification)
        .filter_by(
            tenant_id=tenant_id,
            idempotency_key=_activation_email_catalog_idempotency_key(tenant_id, organization, owner),
            template_id="email.catalog.organization_provisioned_successfully",
        )
        .one_or_none()
    )
    if notification is not None:
        return notification
    return None


def _activation_event_timestamp(organization: Organization) -> str:
    settings = organization.settings if isinstance(organization.settings, dict) else {}
    activation = settings.get("activation")
    timestamp = activation.get("activated_at") if isinstance(activation, dict) else None
    if not isinstance(timestamp, str) or not timestamp.strip():
        raise ValueError("Workspace activation timestamp is unavailable.")
    try:
        parsed = datetime.fromisoformat(timestamp.strip().replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("Workspace activation timestamp is invalid.") from None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("Workspace activation timestamp must include a timezone.")
    return timestamp.strip()


def _activation_email_skip_reason(owner: UserAccount | None) -> str | None:
    if owner is None:
        return "owner_missing"
    attributes = owner.attributes if isinstance(owner.attributes, dict) else {}
    if attributes.get("email_verified") is not True:
        return "owner_email_not_verified"
    if not str(owner.email or "").strip():
        return "owner_email_missing"
    return None


def _queue_application_review_email(
    session,
    *,
    submission: OnboardingSubmission,
    organization: Organization,
    decision_record: OnboardingApplicationDecision,
    decision: str,
    reason: str,
    information_requests: list[dict[str, Any]],
    evidence_required: list[str],
    reapplication_allowed: bool,
    appeal_allowed: bool,
    appeal_deadline: datetime | None,
) -> None:
    key_by_decision = {
        "start_review": "organization_application_under_review",
        "approve": "organization_application_approved",
        "reject": "organization_application_rejected",
        "request_information": "additional_information_required",
        "request_verification": "additional_information_required",
    }
    key = key_by_decision.get(decision)
    if key is None:
        return

    owner = session.query(UserAccount).filter_by(
        id=organization.owner_user_id,
        tenant_id=submission.tenant_id,
    ).one_or_none() if organization.owner_user_id else None
    skip_reason = _activation_email_skip_reason(owner)
    if owner is None or skip_reason is not None:
        logger.warning(
            "Application review email not queued (organization_id=%s, template=%s, reason=%s).",
            organization.id,
            key,
            skip_reason or "owner_missing",
        )
        return

    if decision == "start_review":
        details = {
            "organization_name": organization.name,
            "application_reference": submission.application_reference,
            "review_status": submission.application_status,
            "review_commencement_date": decision_record.decided_at.date(),
            "verification_stage": submission.organization_verification_status,
            "next_steps": "PesaGuard will contact you if more information or verification is needed.",
        }
    elif decision == "approve":
        details = {
            "organization_name": organization.name,
            "organization_id": organization.id,
            "application_reference": submission.application_reference,
            "approval_confirmation": "Your organization application has been approved.",
            "approval_timestamp": decision_record.decided_at,
            "approved_organization_status": organization.status.upper(),
            "workspace_provisioning_status": submission.provisioning_status,
            "next_steps": (
                "Sign in to your active workspace."
                if submission.provisioning_status == "ACTIVE"
                else "Check your application status while workspace provisioning proceeds."
            ),
            "information_about_account_access": (
                "Sign in with your verified account. Workspace access is available after provisioning completes."
            ),
        }
    elif decision == "reject":
        details = {
            "organization_name": organization.name,
            "application_id": submission.id,
            "decision_status": submission.application_status,
            "decision_timestamp": decision_record.decided_at,
            "permitted_rejection_reason": reason,
            "whether_resubmission_is_possible": "Yes" if reapplication_allowed else "No",
            "appeal_support_information": (
                "An appeal is available through PesaGuard support."
                if appeal_allowed
                else "Contact PesaGuard support if you have questions about this decision."
            ),
        }
        if reapplication_allowed:
            details["required_corrections_if_permitted"] = reason
        if appeal_allowed and appeal_deadline is not None:
            details["appeal_support_information"] += f" Appeal deadline: {appeal_deadline.isoformat()}."
    else:
        requested_sections = list(dict.fromkeys(
            item["section"] for item in information_requests
        ))
        document_categories = list(dict.fromkeys([*requested_sections, *evidence_required]))
        requested_count = len(information_requests) or len(evidence_required)
        details = {
            "organization_name": organization.name,
            "application_id": submission.id,
            "request_reference": decision_record.id,
            "reviewer_request_summary": reason,
            "missing_information_checklist": (
                f"{requested_count} item(s) require attention. Sign in to view the complete checklist."
            ),
            "instructions_for_submitting_corrections": (
                "Sign in to PesaGuard and provide each requested item through the application workflow."
            ),
        }
        if document_categories:
            details["document_categories_involved"] = document_categories
        due_dates = [
            item["due_at"]
            for item in information_requests
            if isinstance(item.get("due_at"), datetime)
        ]
        if due_dates:
            details["deadline_if_applicable"] = min(due_dates).isoformat()

    from communications.email_catalog import (
        catalog_admin_action_url,
        queue_catalog_email_for_account,
        queue_catalog_email_for_platform_admins,
    )

    notification = queue_catalog_email_for_account(
        session,
        key=key,
        tenant_id=submission.tenant_id,
        account=owner,
        event_id=decision_record.id,
        event_timestamp=decision_record.decided_at,
        template_variables={"event_timezone": "Africa/Nairobi"},
        details=details,
    )
    if notification is None:
        logger.warning(
            "Application review email suppressed by communication policy (organization_id=%s, template=%s).",
            organization.id,
            key,
        )


def _activation_email_projection(session, submission: OnboardingSubmission, organization: Organization) -> dict[str, Any]:
    from communications.models import CommunicationOutboxEntry

    owner = session.query(UserAccount).filter_by(
        id=organization.owner_user_id,
        tenant_id=submission.tenant_id,
    ).one_or_none() if organization.owner_user_id else None
    skip_reason = _activation_email_skip_reason(owner)
    if owner is None:
        return {
            "status": "not_queued",
            "outbox_status": None,
            "attempt_count": 0,
            "max_attempts": 0,
            "failure_code": None,
            "reason": skip_reason,
            "retryable": False,
        }

    notification = _activation_email_notification(
        session,
        tenant_id=submission.tenant_id,
        organization=organization,
        owner=owner,
    )
    if notification is None:
        return {
            "status": "not_queued",
            "outbox_status": None,
            "attempt_count": 0,
            "max_attempts": 0,
            "failure_code": None,
            "reason": skip_reason or "activation_email_not_queued",
            "retryable": (
                submission.application_status == "ACTIVE"
                and organization.status == "active"
                and skip_reason is None
            ),
        }

    outbox_entry = session.query(CommunicationOutboxEntry).filter_by(
        tenant_id=submission.tenant_id,
        notification_id=notification.id,
    ).one_or_none()
    failure_code = notification.failure_code
    if not isinstance(failure_code, str) or not re.fullmatch(r"[A-Z0-9_]{1,64}", failure_code):
        failure_code = "delivery_failed" if notification.failure_reason else None
    return {
        "status": notification.status,
        "outbox_status": outbox_entry.status if outbox_entry else None,
        "attempt_count": outbox_entry.attempt_count if outbox_entry else 0,
        "max_attempts": outbox_entry.max_attempts if outbox_entry else 0,
        "failure_code": failure_code,
        "reason": None,
        "retryable": bool(
            skip_reason is None
            and submission.application_status == "ACTIVE"
            and organization.status == "active"
            and outbox_entry
            and outbox_entry.status == "dead_letter"
        ) or bool(
            skip_reason is None
            and submission.application_status == "ACTIVE"
            and organization.status == "active"
            and outbox_entry is None
        ),
    }


def _activate_workspace(session, submission: OnboardingSubmission, actor_user_id: str) -> bool:
    organization = session.query(Organization).filter_by(
        id=submission.organization_id,
        tenant_id=submission.tenant_id,
    ).with_for_update().first()
    if organization is None or not organization.owner_user_id:
        return False
    owner = session.query(UserAccount).filter_by(
        id=organization.owner_user_id,
        tenant_id=organization.tenant_id,
    ).with_for_update().first()
    if owner is None:
        return False
    email_skip_reason = _activation_email_skip_reason(owner)
    if email_skip_reason:
        logger.error(
            "Workspace activation blocked (organization_id=%s, reason=%s).",
            organization.id,
            email_skip_reason,
        )
        return False
    verification = (owner.attributes or {}).get("organization_verification", {})
    if not isinstance(verification, dict) or verification.get("status") not in {"verified", "not_required"}:
        return False
    if submission.application_status != "APPROVED":
        return False
    if submission.organization_verification_status not in {"VERIFIED", "NOT_REQUIRED"}:
        return False

    now = _now()
    was_active = organization.status == "active"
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
    elif job.status == "completed":
        return True
    elif job.status != "processing":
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
    active_memberships = session.query(OrganizationMembership).filter_by(
        tenant_id=submission.tenant_id,
        organization_id=organization.id,
        active=True,
    ).with_for_update().all()
    member_ids = {item.user_id for item in active_memberships}
    if member_ids:
        member_accounts = session.query(UserAccount).filter(
            UserAccount.tenant_id == submission.tenant_id,
            UserAccount.id.in_(member_ids),
        ).with_for_update().all()
        for member_account in member_accounts:
            attributes = dict(member_account.attributes or {})
            attributes["onboarding_completed"] = True
            attributes["onboarding_current_step"] = "complete"
            member_account.attributes = attributes
            flag_modified(member_account, "attributes")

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
    if not was_active:
        session.add(TenantLifecycleEvent(
            id=f"tenant_lifecycle_{uuid.uuid4().hex[:20]}",
            tenant_id=submission.tenant_id,
            organization_id=organization.id,
            submission_id=submission.id,
            event_type="activated",
            reason="Organization onboarding approved and workspace provisioning completed.",
            actor_user_id=actor_user_id,
            created_at=now,
        ))
    submission.application_status = "ACTIVE"
    submission.provisioning_status = "ACTIVE"
    submission.updated_at = now
    if (submission.metadata_json or {}).get("direct_access") is True:
        source_request = session.query(AssistedOnboardingRequest).filter_by(
            id=(submission.metadata_json or {}).get("source_access_request_id"),
            status="APPROVED",
        ).with_for_update().one_or_none()
        if source_request is not None:
            source_request.status = "FULFILLED"
            source_request.customer_visible_update = "Your workspace is active. Sign in to continue."
            source_request.updated_at = now
            event_key = f"approved-access-activated:{submission.id}"
            if session.query(AssistedOnboardingRequestEvent.id).filter_by(
                request_id=source_request.id, idempotency_key=event_key,
            ).first() is None:
                session.add(AssistedOnboardingRequestEvent(
                    id=f"assisted_request_event_{uuid.uuid4().hex[:24]}",
                    request_id=source_request.id,
                    event_type="request_fulfilled",
                    from_status="APPROVED",
                    to_status="FULFILLED",
                    actor_user_id=actor_user_id,
                    details={"organization_id": organization.id, "submission_id": submission.id},
                    idempotency_key=event_key,
                    created_at=now,
                ))
    job.status = "completed"
    job.completed_at = now
    job.updated_at = now
    _event(
        session,
        tenant_id=submission.tenant_id,
        organization_id=organization.id,
        submission_id=submission.id,
        event_type="provisioning_completed",
        idempotency_key=f"provisioning-completed:{submission.id}",
        actor_user_id=actor_user_id,
        from_status="PROVISIONING",
        to_status="PROVISIONED",
        visibility="customer",
    )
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
    if not _enqueue_workspace_activation_email(
        session,
        organization=organization,
        owner=owner,
        event_timestamp=now,
    ):
        raise RuntimeError("workspace activation email prerequisites changed during activation")
    attempt_number = _next_provisioning_step_attempt(session, job)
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
            attempt_number=attempt_number,
            now=now,
            step_order=step_order,
        )
    return True


def process_queued_onboarding_provisioning(session_factory, *, now=None, limit: int = 20) -> dict[str, int]:
    """Execute a bounded batch of durable, database-backed provisioning jobs."""
    now = now or _now()
    stats = {"claimed": 0, "completed": 0, "failed": 0}
    with session_factory() as session:
        ids = [row[0] for row in session.query(OnboardingProvisioningJob.id)
               .filter(OnboardingProvisioningJob.status == "queued")
               .order_by(OnboardingProvisioningJob.created_at)
               .limit(max(1, min(int(limit), 100))).all()]
    for job_id in ids:
        stats_before_job = dict(stats)
        with session_factory() as session:
            try:
                with session.begin():
                    candidate = session.query(OnboardingProvisioningJob).filter_by(
                        id=job_id,
                    ).one_or_none()
                    if candidate is None or candidate.status != "queued":
                        continue
                    submission = session.query(OnboardingSubmission).filter_by(
                        id=candidate.submission_id,
                        tenant_id=candidate.tenant_id,
                        organization_id=candidate.organization_id,
                    ).filter(formal_review_eligible()).with_for_update(skip_locked=True).first()
                    if submission is None:
                        job = session.query(OnboardingProvisioningJob).filter_by(
                            id=job_id,
                        ).with_for_update(skip_locked=True).first()
                        if job is not None and job.status == "queued":
                            job.status = "failed"
                            job.last_error_code = "application_not_eligible"
                            job.updated_at = now
                        continue
                    job = session.query(OnboardingProvisioningJob).filter_by(
                        id=job_id,
                    ).with_for_update(skip_locked=True).first()
                    if job is None or job.status != "queued":
                        continue
                    organization = session.query(Organization).filter_by(
                        id=job.organization_id, tenant_id=job.tenant_id,
                    ).with_for_update().first()
                    if (
                        organization is not None
                        and submission.application_status == "ACTIVE"
                        and submission.provisioning_status == "ACTIVE"
                        and organization.status == "active"
                    ):
                        job.status = "completed"
                        job.completed_at = job.completed_at or now
                        job.updated_at = now
                        stats["completed"] += 1
                        continue
                    owner = session.query(UserAccount).filter_by(
                        id=organization.owner_user_id,
                        tenant_id=job.tenant_id,
                    ).with_for_update().one_or_none() if (
                        organization is not None and organization.owner_user_id
                    ) else None
                    organization_eligible = (
                        organization is not None
                        and organization.status in {"active", "pending_verification"}
                    )
                    owner_eligible = owner is not None and owner.status == "active"
                    if (
                        not organization_eligible
                        or submission.application_status != "APPROVED"
                        or not owner_eligible
                    ):
                        failure_code = (
                            "application_not_eligible"
                            if submission.application_status != "APPROVED"
                            else "organization_not_eligible"
                            if not organization_eligible
                            else "owner_account_not_eligible"
                        )
                        job.status = "failed"
                        job.last_error_code = failure_code
                        job.updated_at = now
                        if submission.application_status == "APPROVED":
                            previous_status = submission.provisioning_status or "NOT_STARTED"
                            submission.provisioning_status = "PROVISIONING_FAILED"
                            submission.updated_at = now
                            _event(
                                session,
                                tenant_id=job.tenant_id,
                                organization_id=job.organization_id,
                                submission_id=submission.id,
                                event_type="provisioning_failed",
                                idempotency_key=f"provisioning-failed:{job.id}:cycle:{job.cycle_number}",
                                actor_user_id="system:onboarding-provisioning-worker",
                                from_status=previous_status,
                                to_status="PROVISIONING_FAILED",
                                visibility="customer",
                                details={
                                    "cycle_number": job.cycle_number,
                                    "failure_code": failure_code,
                                },
                            )
                            applicant = session.query(UserAccount).filter_by(
                                id=submission.requested_by_user_id,
                                tenant_id=job.tenant_id,
                            ).one_or_none()
                            if applicant is not None and applicant.status == "active":
                                _notify(
                                    session,
                                    tenant_id=job.tenant_id,
                                    user_id=applicant.id,
                                    organization_id=job.organization_id,
                                    notification_type="provisioning_failed",
                                    title="Workspace provisioning needs attention",
                                    message="Your approval is preserved. Contact support for help with workspace activation.",
                                    href="/onboarding/support",
                                    idempotency_key=f"provisioning-failed:{job.id}:cycle:{job.cycle_number}",
                                )
                        stats["failed"] += 1
                        continue
                    job.status = "processing"
                    job.attempt_count += 1
                    job.started_at = now
                    job.updated_at = now
                    submission.provisioning_status = "PROVISIONING"
                    stats["claimed"] += 1
                    _event(
                        session,
                        tenant_id=job.tenant_id,
                        organization_id=job.organization_id,
                        submission_id=submission.id,
                        event_type="provisioning_started",
                        idempotency_key=f"provisioning-start:{job.id}:cycle:{job.cycle_number}",
                        actor_user_id="system:onboarding-provisioning-worker",
                        from_status="queued",
                        to_status="processing",
                        visibility="customer",
                        details={"cycle_number": job.cycle_number},
                    )
                    if owner is not None:
                        _notify(
                            session,
                            tenant_id=job.tenant_id,
                            user_id=owner.id,
                            organization_id=organization.id,
                            notification_type="provisioning_started",
                            title="Workspace provisioning started",
                            message="Your approved application is being prepared for workspace activation.",
                            href="/onboarding/status",
                            idempotency_key=f"provisioning-start:{job.id}:cycle:{job.cycle_number}",
                        )
                    if owner is not None and _activation_email_skip_reason(owner) is None:
                        from communications.email_catalog import queue_catalog_email_for_account
                        queue_catalog_email_for_account(
                            session, key="organization_provisioning_started",
                            tenant_id=job.tenant_id, account=owner,
                            event_id=f"{job.id}-cycle-{job.cycle_number}-started",
                            event_timestamp=now,
                            details={
                                "organization_name": organization.name,
                                "organization_id": organization.id,
                                "application_reference": submission.application_reference,
                                "provisioning_start_timestamp": now.isoformat(),
                                "provisioning_status": "PROVISIONING",
                                "services_resources_being_configured": "Workspace, owner membership, and tenant defaults.",
                                "next_steps": "Check your application status for progress.",
                                "support_link": public_url("/support"),
                            },
                        )
                    if _activate_workspace(session, submission, "system:onboarding-provisioning-worker"):
                        stats["completed"] += 1
                    else:
                        job.status = "failed"
                        job.last_error_code = "activation_requirements_pending"
                        job.updated_at = now
                        submission.provisioning_status = "PROVISIONING_FAILED"
                        _event(
                            session,
                            tenant_id=job.tenant_id,
                            organization_id=job.organization_id,
                            submission_id=submission.id,
                            event_type="provisioning_failed",
                            idempotency_key=f"provisioning-failed:{job.id}:cycle:{job.cycle_number}",
                            actor_user_id="system:onboarding-provisioning-worker",
                            from_status="PROVISIONING",
                            to_status="PROVISIONING_FAILED",
                            visibility="customer",
                            details={"cycle_number": job.cycle_number},
                        )
                        if owner is not None:
                            _notify(
                                session,
                                tenant_id=job.tenant_id,
                                user_id=owner.id,
                                organization_id=organization.id,
                                notification_type="provisioning_failed",
                                title="Workspace provisioning needs attention",
                                message="Your approval is preserved. Contact support for help with workspace activation.",
                                href="/onboarding/support",
                                idempotency_key=f"provisioning-failed:{job.id}:cycle:{job.cycle_number}",
                            )
                        _record_provisioning_step(
                            session, job, "organization_validation", "failed",
                            attempt_number=_next_provisioning_step_attempt(session, job),
                            now=now, step_order=1, error_code="activation_requirements_pending",
                        )
                        stats["failed"] += 1
                        from communications.email_catalog import catalog_admin_action_url, queue_catalog_email_for_platform_admins
                        action_url = catalog_admin_action_url("organization_provisioning_failed", reference=submission.application_reference)
                        event_id = f"{job.id}-cycle-{job.cycle_number}-failed"
                        queue_catalog_email_for_platform_admins(
                            session, key="organization_provisioning_failed", event_id=event_id,
                            action_url=action_url, event_timestamp=_utc_isoformat(now),
                            idempotency_key_prefix=f"email-catalog:organization-provisioning-failed:{event_id}",
                            template_variables={"organization_name": organization.name},
                            details={"organization_name": organization.name,
                                     "organization_id": organization.id,
                                     "application_id": submission.application_reference,
                                     "failed_provisioning_stage": "workspace_activation_preconditions",
                                     "failure_timestamp": _utc_isoformat(now),
                                     "safe_error_category": "Workspace activation requirements are unmet.",
                                     "retry_status": "Retry is available after the requirements are corrected.",
                                     "correlation_id": job.id,
                                     "relevant_admin_diagnostic_link": action_url,
                                     "assigned_operational_owner": "Unassigned; sent to verified platform administrators."},
                        )
            except Exception as exc:
                stats.update(stats_before_job)
                logger.error(
                    "Onboarding provisioning worker transaction failed (job_id=%s, error_type=%s).",
                    job_id,
                    type(exc).__name__,
                )
                try:
                    with session_factory() as failure_session:
                        with failure_session.begin():
                            failed_job = failure_session.query(
                                OnboardingProvisioningJob
                            ).filter_by(id=job_id).with_for_update().one_or_none()
                            if failed_job is None or failed_job.status != "queued":
                                continue
                            failed_job.attempt_count += 1
                            failed_job.last_error_code = "worker_transaction_failed"
                            failed_job.updated_at = now
                            _record_provisioning_step(
                                failure_session,
                                failed_job,
                                "worker_execution",
                                "failed",
                                attempt_number=_next_provisioning_step_attempt(failure_session, failed_job),
                                now=now,
                                step_order=7,
                                error_code="worker_transaction_failed",
                            )
                            stats["claimed"] += 1
                            if failed_job.attempt_count >= MAX_PROVISIONING_ATTEMPTS:
                                failed_job.status = "failed"
                                failed_job.completed_at = now
                                submission = failure_session.query(
                                    OnboardingSubmission
                                ).filter_by(
                                    id=failed_job.submission_id,
                                    tenant_id=failed_job.tenant_id,
                                    organization_id=failed_job.organization_id,
                                ).with_for_update().one_or_none()
                                if (
                                    submission is not None
                                    and submission.application_status == "APPROVED"
                                ):
                                    previous_status = (
                                        submission.provisioning_status or "NOT_STARTED"
                                    )
                                    submission.provisioning_status = "PROVISIONING_FAILED"
                                    submission.updated_at = now
                                    _event(
                                        failure_session,
                                        tenant_id=failed_job.tenant_id,
                                        organization_id=failed_job.organization_id,
                                        submission_id=submission.id,
                                        event_type="provisioning_failed",
                                        idempotency_key=(
                                            f"provisioning-failed:{failed_job.id}:"
                                            f"cycle:{failed_job.cycle_number}:"
                                            f"attempt:{failed_job.attempt_count}"
                                        ),
                                        actor_user_id="system:onboarding-provisioning-worker",
                                        from_status=previous_status,
                                        to_status="PROVISIONING_FAILED",
                                        visibility="customer",
                                        details={
                                            "cycle_number": failed_job.cycle_number,
                                            "failure_code": "worker_transaction_failed",
                                        },
                                    )
                                    owner = failure_session.query(UserAccount).filter_by(
                                        id=submission.requested_by_user_id,
                                        tenant_id=failed_job.tenant_id,
                                    ).one_or_none()
                                    if owner is not None:
                                        _notify(
                                            failure_session,
                                            tenant_id=failed_job.tenant_id,
                                            user_id=owner.id,
                                            organization_id=failed_job.organization_id,
                                            notification_type="provisioning_failed",
                                            title="Workspace provisioning needs attention",
                                            message="Your approval is preserved. Contact support for help with workspace activation.",
                                            href="/onboarding/support",
                                            idempotency_key=(
                                                f"provisioning-failed:{failed_job.id}:"
                                                f"cycle:{failed_job.cycle_number}"
                                            ),
                                        )
                                stats["failed"] += 1
                except Exception as failure_persistence_error:
                    logger.error(
                        "Could not persist onboarding provisioning failure (job_id=%s, error_type=%s).",
                        job_id,
                        type(failure_persistence_error).__name__,
                    )
                continue
    return stats


@bp.get("/invitations/validate/<token>")
def validate_onboarding_invitation(token: str):
    if not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", token):
        return jsonify({"error": "invitation_unavailable", "message": "This invitation is invalid or expired."}), 404
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with _session_factory()() as session:
        invitation = session.query(OrganizationInvitation).filter_by(token_digest=digest).first()
        if invitation is None:
            return jsonify({"error": "invitation_unavailable", "message": "This invitation is invalid or expired."}), 404
        organization = session.query(Organization).filter_by(
            id=invitation.organization_id,
            tenant_id=invitation.tenant_id,
        ).first()
        expires_at = invitation.expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        if organization is None or invitation.status != "pending" or expires_at <= _now():
            return jsonify({"error": "invitation_unavailable", "message": "This invitation is invalid or expired."}), 404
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
    role = str(payload.get("role") or "owner").strip()
    administrator_name = str(payload.get("administrator_name") or "").strip() or None
    registration_number = str(payload.get("registration_number") or "").strip() or None
    if not organization_name or len(organization_name) > 160:
        return jsonify({"error": "invalid_invitation"}), 400
    if not administrator_email or role != "owner":
        return jsonify({"error": "invalid_invitation"}), 400
    actor = _principal()
    try:
        with _session_factory()() as session:
            with session.begin():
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
                    tenant_id=new_account_tenant_id(session),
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
                    _record_assisted_request_invitation_event(
                        session, invitation, event_type="invitation_expired",
                        actor_user_id=_user_id(actor),
                        details={"expired_at": now.isoformat()},
                    )
                    from pesaguard.modules.notifications.reminder_lifecycle import (
                        cancel_secure_reminders_for_invitation,
                    )

                    cancel_secure_reminders_for_invitation(session, invitation.id)
                    return jsonify({"error": "invitation_expired"}), 409
                invitation.status = "revoked"
                invitation.revoked_at = now
                _record_assisted_request_invitation_event(
                    session, invitation, event_type="invitation_revoked",
                    actor_user_id=_user_id(actor),
                    details={"revoked_at": now.isoformat()},
                )
                from pesaguard.modules.notifications.reminder_lifecycle import (
                    cancel_secure_reminders_for_invitation,
                )

                cancel_secure_reminders_for_invitation(session, invitation.id)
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
    actor = _principal()
    token = secrets.token_urlsafe(32)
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
                invitation.token_digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
                invitation.expires_at = now + timedelta(days=7)
                invitation.provider_status = "unknown"
                from pesaguard.modules.notifications.reminder_lifecycle import (
                    cancel_secure_reminders_for_invitation,
                )
                from pesaguard.workers.notifications.delivery_capabilities import (
                    create_invitation_issuance_capability,
                )

                cancel_secure_reminders_for_invitation(session, invitation.id)
                create_invitation_issuance_capability(session, invitation, token)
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
                from pesaguard.modules.notifications.reminder_lifecycle import (
                    cancel_secure_reminders_for_invitation,
                )

                cancel_secure_reminders_for_invitation(session, invitation.id)
                invitation.expires_at = expires_at
                _record_assisted_request_invitation_event(
                    session, invitation, event_type="invitation_expiry_extended",
                    actor_user_id=_user_id(actor),
                    details={"expires_at": expires_at.isoformat()},
                    idempotency_suffix=expires_at.isoformat(),
                )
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
        applications = session.query(OnboardingSubmission).filter(formal_review_eligible())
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
            for status in ("queued", "processing", "completed", "failed", "cancelled")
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
    reference = str(request.args.get("reference") or "").strip()
    if reference and not re.fullmatch(r"PG-[A-Z0-9-]{8,40}", reference):
        return jsonify({"error": "invalid_application_reference"}), 400
    status_group = str(request.args.get("status_group") or "").strip().lower()
    if status_group not in {"", "approved"}:
        return jsonify({"error": "invalid_status_group"}), 400
    if method and method not in METHODS:
        return jsonify({"error": "invalid_method"}), 400
    with _session_factory()() as session:
        query = session.query(OnboardingSubmission, Organization).join(
            Organization,
            (Organization.id == OnboardingSubmission.organization_id)
            & (Organization.tenant_id == OnboardingSubmission.tenant_id),
        )
        query = query.filter(formal_review_eligible())
        if reference:
            query = query.filter(OnboardingSubmission.application_reference == reference)
        if method:
            query = query.filter(OnboardingSubmission.onboarding_method == method)
        if status:
            query = query.filter(OnboardingSubmission.application_status == status)
        if status_group == "approved":
            query = query.filter(OnboardingSubmission.application_status.in_(
                ("APPROVED", "PROVISIONING", "PROVISIONING_FAILED", "ACTIVE"),
            ))
        total = query.count()
        rows = query.order_by(OnboardingSubmission.created_at.desc()).offset(offset).limit(limit).all()
        requests_by_submission: dict[tuple[str, str], list[dict[str, Any]]] = {}
        submission_ids = [submission.id for submission, _organization in rows]
        withdrawal_by_submission: dict[tuple[str, str], dict[str, Any]] = {}
        if submission_ids:
            withdrawal_events = session.query(OnboardingTimelineEvent).filter(
                OnboardingTimelineEvent.tenant_id.in_({
                    submission.tenant_id for submission, _organization in rows
                }),
                OnboardingTimelineEvent.submission_id.in_(submission_ids),
                OnboardingTimelineEvent.event_type == "application_withdrawn",
            ).order_by(OnboardingTimelineEvent.created_at.desc()).all()
            for event in withdrawal_events:
                withdrawal_by_submission.setdefault(
                    (event.tenant_id, event.submission_id),
                    {
                        "previous_status": event.from_status,
                        "withdrawn_at": event.created_at.isoformat(),
                        "actor_user_id": event.actor_user_id,
                        "reason": (event.details or {}).get("reason"),
                    },
                )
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
                "withdrawal": withdrawal_by_submission.get(
                    (submission.tenant_id, submission.id),
                ),
            } for submission, organization in rows],
            "total": total,
            "limit": limit,
            "offset": offset,
        }), 200


@bp.get("/admin/applications/<application_reference>")
@require_auth("manage:all_tenants")
def onboarding_admin_application_detail(application_reference: str):
    with _session_factory()() as session:
        matches = session.query(OnboardingSubmission, Organization).join(
            Organization,
            (Organization.id == OnboardingSubmission.organization_id)
            & (Organization.tenant_id == OnboardingSubmission.tenant_id),
        ).filter(
            OnboardingSubmission.application_reference == application_reference,
            formal_review_eligible(),
        ).limit(2).all()
        if not matches:
            return jsonify({"error": "application_not_found"}), 404
        if len(matches) > 1:
            return jsonify({"error": "ambiguous_application_reference"}), 409
        submission, organization = matches[0]
        withdrawal_event = session.query(OnboardingTimelineEvent).filter_by(
            tenant_id=submission.tenant_id,
            submission_id=submission.id,
            event_type="application_withdrawn",
        ).order_by(OnboardingTimelineEvent.created_at.desc()).first()
        history = session.query(OnboardingTimelineEvent).filter_by(
            tenant_id=submission.tenant_id,
            submission_id=submission.id,
        ).order_by(
            OnboardingTimelineEvent.created_at.asc(),
            OnboardingTimelineEvent.id.asc(),
        ).all()
        revision = session.query(OnboardingSubmissionRevision).filter_by(
            tenant_id=submission.tenant_id,
            organization_id=submission.organization_id,
            submission_id=submission.id,
        ).order_by(
            OnboardingSubmissionRevision.revision_number.desc(),
        ).first()

        revision_payload = None
        if revision is not None:
            try:
                snapshot = decrypt_value(revision.encrypted_snapshot)
            except (TypeError, ValueError):
                logger.exception(
                    "Unable to decrypt onboarding application revision %s.",
                    revision.id,
                )
                return jsonify({"error": "application_detail_unavailable"}), 503
            if not isinstance(snapshot, dict):
                logger.error("Onboarding application revision %s has an invalid snapshot.", revision.id)
                return jsonify({"error": "application_detail_unavailable"}), 503

            submitted_data = snapshot.get("onboarding_data")
            if not isinstance(submitted_data, dict):
                submitted_data = {}
            profile: dict[str, Any] = {}
            for field in sorted(ADMIN_APPLICATION_REVIEW_FIELDS):
                if field not in submitted_data:
                    continue
                value = submitted_data[field]
                nested_fields = ADMIN_APPLICATION_NESTED_FIELDS.get(field)
                if nested_fields is not None:
                    if not isinstance(value, list):
                        continue
                    records = []
                    for item in value:
                        if not isinstance(item, dict):
                            continue
                        record = {}
                        for nested_field in sorted(nested_fields):
                            nested_value = item.get(nested_field)
                            if isinstance(nested_value, (str, bool, int, float)):
                                record[nested_field] = nested_value
                            elif nested_field == "permissions" and isinstance(nested_value, list):
                                record[nested_field] = [
                                    permission for permission in nested_value
                                    if isinstance(permission, str)
                                ]
                        records.append(record)
                    profile[field] = records
                elif field in {"use_cases", "selected_source_ids", "selected_service_ids"}:
                    if isinstance(value, list) and all(isinstance(item, str) for item in value):
                        profile[field] = value
                elif isinstance(value, (str, bool, int, float)):
                    profile[field] = value

            raw_documents = snapshot.get("documents")
            documents = []
            if isinstance(raw_documents, list):
                for item in raw_documents:
                    if not isinstance(item, dict):
                        continue
                    documents.append({
                        key: item[key]
                        for key in ("id", "document_type", "version", "file_name", "verification_status", "uploaded_at")
                        if key in item and isinstance(item[key], (str, int))
                    })
            raw_agreements = snapshot.get("agreements")
            agreements = {
                key: value
                for key, value in raw_agreements.items()
                if isinstance(key, str) and isinstance(value, str)
            } if isinstance(raw_agreements, dict) else {}
            revision_payload = {
                "number": revision.revision_number,
                "status": revision.status,
                "submitted_at": snapshot.get("submitted_at")
                if isinstance(snapshot.get("submitted_at"), str)
                else revision.created_at.isoformat(),
                "profile": profile,
                "documents": documents,
                "agreement_versions": agreements,
            }

        response = jsonify({
            "application": {
                "application_reference": submission.application_reference,
                "tenant_id": submission.tenant_id,
                "organization_id": organization.id,
                "organization_name": organization.name,
                "method": submission.onboarding_method,
                "status": submission.application_status,
                "provisioning_status": submission.provisioning_status,
                "revision": revision_payload,
                "withdrawal": ({
                    "previous_status": withdrawal_event.from_status,
                    "withdrawn_at": withdrawal_event.created_at.isoformat(),
                    "actor_user_id": withdrawal_event.actor_user_id,
                    "reason": (withdrawal_event.details or {}).get("reason"),
                } if withdrawal_event is not None else None),
                "history": [{
                    "event_type": item.event_type,
                    "from_status": item.from_status,
                    "to_status": item.to_status,
                    "actor_user_id": item.actor_user_id,
                    "created_at": item.created_at.isoformat(),
                    "details": item.details,
                } for item in history],
            },
        })
        response.headers["Cache-Control"] = "private, no-store"
        return response, 200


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
    expected_status = payload.get("expected_application_status")
    if expected_status is not None and expected_status not in ("SUBMITTED", "UNDER_REVIEW", "ACTION_REQUIRED"):
        return jsonify({"error": "invalid_application_status"}), 400
    expected_revision = payload.get("expected_revision_number")
    if expected_revision is not None and (type(expected_revision) is not int or expected_revision < 1):
        return jsonify({"error": "invalid_application_revision"}), 400
    evidence_required = payload.get("evidence_required")
    if evidence_required is None:
        evidence_required = []
    if (
        not isinstance(evidence_required, list)
        or len(evidence_required) > 20
        or any(
            not isinstance(item, str)
            or not item.strip()
            or len(item.strip()) > 128
            or item.strip() not in ONBOARDING_EVIDENCE_TYPES
            for item in evidence_required
        )
    ):
        return jsonify({"error": "invalid_review"}), 400
    evidence_required = list(dict.fromkeys(item.strip() for item in evidence_required))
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
    if decision == "request_verification" and not evidence_required:
        return jsonify({"error": "verification_evidence_required"}), 400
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
                matches = session.query(OnboardingSubmission).filter_by(
                    application_reference=application_reference,
                ).filter(formal_review_eligible()).with_for_update().limit(2).all()
                if not matches:
                    return jsonify({"error": "application_not_found"}), 404
                if len(matches) > 1:
                    return jsonify({"error": "ambiguous_application_reference"}), 409
                submission = matches[0]
                if actor_id == submission.requested_by_user_id:
                    return jsonify({"error": "reviewer_separation_of_duties"}), 409
                if expected_status is not None and expected_status != submission.application_status:
                    return jsonify({
                        "error": "application_changed_since_review",
                        "message": "The application status changed. Reload its details before recording a review decision.",
                    }), 409
                if expected_revision is not None:
                    latest_revision = session.query(func.max(OnboardingSubmissionRevision.revision_number)).filter_by(
                        tenant_id=submission.tenant_id,
                        organization_id=submission.organization_id,
                        submission_id=submission.id,
                    ).scalar()
                    if expected_revision != latest_revision:
                        return jsonify({
                            "error": "application_changed_since_review",
                            "message": "The applicant updated this application. Reload its details before recording a review decision.",
                        }), 409
                allowed_states = (
                    {"SUBMITTED", "UNDER_REVIEW", "ACTION_REQUIRED"}
                    if decision != "start_review"
                    else {"SUBMITTED"}
                )
                if submission.application_status not in allowed_states:
                    return jsonify({"error": "application_not_reviewable"}), 409
                if submission.onboarding_method == "ASSISTED":
                    if not submission.assisted_case_id:
                        return jsonify({"error": "assisted_case_unavailable"}), 409
                    assisted_case = session.query(AssistedOnboardingCase).filter_by(
                        id=submission.assisted_case_id,
                        tenant_id=submission.tenant_id,
                        organization_id=submission.organization_id,
                    ).with_for_update().first()
                    if assisted_case is None:
                        return jsonify({"error": "assisted_case_unavailable"}), 409
                    preparer_ids = {
                        user_id
                        for user_id in (
                            assisted_case.created_by_user_id,
                            assisted_case.assigned_to_user_id,
                        )
                        if isinstance(user_id, str) and user_id
                    }
                    assignment_events = session.query(AuditEvent).filter_by(
                        tenant_id=assisted_case.tenant_id,
                        aggregate_type="assisted_onboarding_case",
                        aggregate_id=assisted_case.id,
                        event_type="assisted_case_assignment_changed",
                    ).all()
                    for event in assignment_events:
                        if isinstance(event.details, dict):
                            preparer_ids.update(
                                value
                                for value in (
                                    event.details.get("previous_assignee_user_id"),
                                    event.details.get("assigned_to_user_id"),
                                )
                                if isinstance(value, str) and value
                            )
                    if actor_id in preparer_ids:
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
                                status="queued",
                                attempt_count=0,
                                cycle_number=1,
                                idempotency_key=f"onboarding-provision:{submission.id}",
                                created_at=_now(),
                                updated_at=_now(),
                            )
                            session.add(job)
                        elif job.status not in {"completed", "processing", "queued"}:
                            job.status = "queued"
                            job.cycle_number += 1
                            job.attempt_count = 0
                            job.last_error_code = None
                            job.updated_at = _now()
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
                _queue_application_review_email(
                    session,
                    submission=submission,
                    organization=organization,
                    decision_record=decision_record,
                    decision=decision,
                    reason=reason,
                    information_requests=information_requests,
                    evidence_required=evidence_required,
                    reapplication_allowed=reapplication_allowed,
                    appeal_allowed=appeal_allowed,
                    appeal_deadline=deadline,
                )
                return jsonify({
                    "application_reference": submission.application_reference,
                    "status": submission.application_status,
                    "provisioning_status": submission.provisioning_status,
                }), (202 if decision == "approve" and submission.provisioning_status == "PROVISIONING" else 200)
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
                information_request = session.query(OnboardingInformationRequest).filter_by(
                    id=request_id,
                ).with_for_update().first()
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
        submission = session.query(OnboardingSubmission).filter_by(
            tenant_id=tenant_id,
            organization_id=case.organization_id,
        ).first()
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
    tenant_id = _tenant_id(_principal())
    if not tenant_id:
        return jsonify({"error": "case_list_unavailable"}), 403
    with _session_factory()() as session:
        query = session.query(AssistedOnboardingCase).filter_by(tenant_id=tenant_id)
        if status:
            query = query.filter_by(status=status)
        cases = query.order_by(AssistedOnboardingCase.created_at.desc()).limit(100).all()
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
        return jsonify({"items": items, "total": total, "status_counts": status_counts}), 200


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
        if _assisted_representative_account(session, tenant_id, user_id) is None:
            return jsonify({"error": "representative_unavailable"}), 403
        query = session.query(AssistedOnboardingCase).filter_by(
            tenant_id=tenant_id,
            assigned_to_user_id=user_id,
        )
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
            eligible_roles = sorted(
                AuthRBAC.normalize_roles(account.roles)
                & ASSISTED_ONBOARDING_REPRESENTATIVE_ROLES
            )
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
    eligible = bool(
        account
        and AuthRBAC.normalize_roles(account.roles)
        & ASSISTED_ONBOARDING_REPRESENTATIVE_ROLES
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
        if case.status in {"closed", "cancelled", "submitted"}:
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
                    eligible = bool(
                        account
                        and AuthRBAC.normalize_roles(account.roles)
                        & ASSISTED_ONBOARDING_REPRESENTATIVE_ROLES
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
        case = session.query(AssistedOnboardingCase).filter_by(
            id=case_id,
            tenant_id=tenant_id,
        ).with_for_update().first()
        if case is None:
            return jsonify({"error": "case_not_found"}), 404
        if case.status in {"submitted", "closed", "cancelled"}:
            return jsonify({"error": "case_not_cancellable"}), 409
        case.status = "cancelled"
        case.updated_at = _now()
        if case.invitation_id:
            invitation = session.query(OrganizationInvitation).filter_by(
                id=case.invitation_id,
                tenant_id=tenant_id,
            ).with_for_update().first()
            if invitation is not None and invitation.status == "pending":
                invitation.status = "revoked"
                invitation.revoked_at = _now()
                from pesaguard.modules.notifications.reminder_lifecycle import (
                    cancel_secure_reminders_for_invitation,
                )

                cancel_secure_reminders_for_invitation(session, invitation.id)
        session.commit()
        return jsonify({"id": case.id, "status": case.status}), 200


@bp.post("/admin/assisted-cases/<case_id>/invite-administrator")
@require_auth("manage:all_tenants")
def invite_assisted_onboarding_administrator(case_id: str):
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
                if case.invitation_id:
                    existing = session.query(OrganizationInvitation).filter_by(
                        id=case.invitation_id,
                        tenant_id=tenant_id,
                    ).first()
                    if existing and existing.status == "pending":
                        return jsonify({"error": "invitation_already_pending"}), 409
                details = json.loads(decrypt_value(case.encrypted_details))
                organization, invitation, token = _make_organization_and_invitation(
                    session,
                    tenant_id=tenant_id,
                    actor_user_id=actor_id,
                    organization_name=details["organization_name"],
                    administrator_email=details["administrator_email"],
                    registration_number=details.get("registration_number"),
                    assisted_case_id=case.id,
                    existing_organization_id=case.organization_id,
                    invitation_role=details.get("requested_role", "owner"),
                )
                _create_invited_submission(
                    session,
                    tenant_id=tenant_id,
                    organization=organization,
                    invitation=invitation,
                    applicant_user_id=actor_id,
                    assisted_case_id=case.id,
                )
                case.organization_id = organization.id
                case.invitation_id = invitation.id
                case.status = "awaiting_administrator"
                case.updated_at = _now()
                if case.source_request_id:
                    event_key = f"invitation-created:{invitation.id}"
                    if not session.query(AssistedOnboardingRequestEvent.id).filter_by(
                        request_id=case.source_request_id,
                        idempotency_key=event_key,
                    ).first():
                        session.add(AssistedOnboardingRequestEvent(
                            id=f"assisted_request_event_{uuid.uuid4().hex[:24]}",
                            request_id=case.source_request_id,
                            event_type="invitation_created",
                            actor_user_id=actor_id,
                            details={"invitation_id": invitation.id, "organization_id": organization.id, "invited_email": invitation.email, "role": invitation.role, "expires_at": invitation.expires_at.isoformat()},
                            idempotency_key=event_key,
                            created_at=_now(),
                        ))
        result = _invitation_email(
            invitation_id=invitation.id,
            email=invitation.email,
            role=invitation.role,
            token=token,
            organization_id=organization.id,
            organization_name=organization.name,
            inviter=actor_id,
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
                    if not result.ok:
                        stored.status = "revoked"
                case_row = session.query(AssistedOnboardingCase).filter_by(
                    id=case_id,
                    tenant_id=tenant_id,
                ).with_for_update().first()
                if case_row is not None and not result.ok:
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
        reference = str(request.args.get("reference") or "").strip()
        query = session.query(OnboardingSubmission).filter_by(
            organization_id=organization_id,
        ).filter(formal_review_eligible())
        if reference:
            query = query.filter_by(application_reference=reference)
        matches = query.limit(2).all()
        if not matches:
            return jsonify({"error": "provisioning_not_found"}), 404
        if len(matches) > 1:
            return jsonify({"error": "ambiguous_application_reference"}), 409
        submission = matches[0]
        job = session.query(OnboardingProvisioningJob).filter_by(
            tenant_id=submission.tenant_id,
            organization_id=organization_id,
            submission_id=submission.id,
        ).first()
        organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=submission.tenant_id,
        ).one_or_none()
        if organization is None:
            return jsonify({"error": "provisioning_not_found"}), 404
        response = jsonify({
            "application_reference": submission.application_reference,
            "application_status": submission.application_status,
            "provisioning_status": submission.provisioning_status,
            "activation_email": _activation_email_projection(session, submission, organization),
            "job": None if job is None else {
                "id": job.id,
                "status": job.status,
                "attempt_count": job.attempt_count,
                "cycle_number": job.cycle_number,
                "last_error_code": job.last_error_code,
                "started_at": job.started_at.isoformat() if job.started_at else None,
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
                for step in (() if job is None else (
                    session.query(OnboardingProvisioningStep)
                    .filter_by(
                        tenant_id=submission.tenant_id,
                        organization_id=organization_id,
                        job_id=job.id,
                        submission_id=submission.id,
                    )
                    .order_by(
                        OnboardingProvisioningStep.attempt_number.asc(),
                        OnboardingProvisioningStep.step_order.asc(),
                    )
                    .all()
                ))
            ],
        })
        response.headers["Cache-Control"] = "private, no-store"
        return response, 200


@bp.post("/admin/organizations/<organization_id>/activation-email/retry")
@require_auth("manage:all_tenants")
def retry_workspace_activation_email(organization_id: str):
    from communications.outbox import replay_dead_letter
    from communications.models import CommunicationOutboxEntry
    from pesaguard.modules.audit.action_audit import ActionAuditRecord, persist_audit_event

    actor_id = _user_id(_principal())

    with _session_factory()() as session:
        reference = str(request.args.get("reference") or "").strip()
        query = session.query(OnboardingSubmission).filter_by(
            organization_id=organization_id,
        ).filter(formal_review_eligible())
        if reference:
            query = query.filter_by(application_reference=reference)
        matches = query.with_for_update().limit(2).all()
        if not matches:
            return jsonify({"error": "provisioning_not_found"}), 404
        if len(matches) > 1:
            return jsonify({"error": "ambiguous_application_reference"}), 409
        submission = matches[0]
        organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=submission.tenant_id,
        ).with_for_update().one_or_none()
        if organization is None:
            return jsonify({"error": "provisioning_not_found"}), 404
        if submission.application_status != "ACTIVE" or organization.status != "active":
            return jsonify({"error": "workspace_not_active"}), 409
        owner = session.query(UserAccount).filter_by(
            id=organization.owner_user_id,
            tenant_id=submission.tenant_id,
        ).one_or_none() if organization.owner_user_id else None
        skip_reason = _activation_email_skip_reason(owner)
        if skip_reason:
            return jsonify({"error": skip_reason}), 409

        notification = _activation_email_notification(
            session,
            tenant_id=submission.tenant_id,
            organization=organization,
            owner=owner,
        )
        if notification is None:
            if not _enqueue_workspace_activation_email(
                session,
                organization=organization,
                owner=owner,
                event_timestamp=_activation_event_timestamp(organization),
            ):
                return jsonify({"error": "activation_email_not_eligible"}), 409
            notification = _activation_email_notification(
                session,
                tenant_id=submission.tenant_id,
                organization=organization,
                owner=owner,
            )
            if notification is None:
                return jsonify({"error": "activation_email_not_queued"}), 409
            outbox_entry = session.query(CommunicationOutboxEntry).filter_by(
                tenant_id=submission.tenant_id,
                notification_id=notification.id,
            ).one()
            persist_audit_event(session, ActionAuditRecord(
                tenant_id=submission.tenant_id,
                actor=actor_id,
                actor_id=actor_id,
                actor_type="user",
                action="onboarding.activation_email_retry_queued",
                category="operations",
                outcome="success",
                severity="notice",
                resource_type="organization",
                resource_id=organization.id,
                correlation_id=submission.id,
                idempotency_key=f"activation-email-retry:{outbox_entry.id}:{uuid.uuid4().hex}",
                details={"notification_id": notification.id, "outbox_id": outbox_entry.id},
            ))
            session.commit()
            return jsonify({"status": "queued"}), 202

        outbox_entry = session.query(CommunicationOutboxEntry).filter_by(
            tenant_id=submission.tenant_id,
            notification_id=notification.id,
        ).with_for_update().one_or_none()
        if outbox_entry is None:
            return jsonify({"error": "activation_email_outbox_missing"}), 409
        if outbox_entry.status == "dead_letter":
            replay_dead_letter(session, outbox_entry.id)
            persist_audit_event(session, ActionAuditRecord(
                tenant_id=submission.tenant_id,
                actor=actor_id,
                actor_id=actor_id,
                actor_type="user",
                action="onboarding.activation_email_retry_queued",
                category="operations",
                outcome="success",
                severity="notice",
                resource_type="organization",
                resource_id=organization.id,
                correlation_id=submission.id,
                idempotency_key=f"activation-email-retry:{outbox_entry.id}:{uuid.uuid4().hex}",
                details={"notification_id": notification.id, "outbox_id": outbox_entry.id},
            ))
            session.commit()
            return jsonify({"status": "queued"}), 202
        if outbox_entry.status in {"pending", "retrying", "leased"}:
            return jsonify({"status": notification.status}), 200
        return jsonify({"error": "activation_email_not_retryable"}), 409


@bp.post("/admin/organizations/<organization_id>/provisioning/retry")
@require_auth("manage:all_tenants")
def retry_onboarding_provisioning(organization_id: str):
    actor_id = _user_id(_principal())
    now = _now()
    with _session_factory()() as session:
        with session.begin():
            reference = str(request.args.get("reference") or "").strip()
            query = session.query(OnboardingSubmission).filter_by(
                organization_id=organization_id,
            ).filter(formal_review_eligible())
            if reference:
                query = query.filter_by(application_reference=reference)
            matches = query.with_for_update().limit(2).all()
            if not matches:
                return jsonify({"error": "provisioning_not_found"}), 404
            if len(matches) > 1:
                return jsonify({"error": "ambiguous_application_reference"}), 409
            submission = matches[0]
            if submission.application_status != "APPROVED":
                return jsonify({"error": "application_not_approved"}), 409
            job = session.query(OnboardingProvisioningJob).filter_by(
                tenant_id=submission.tenant_id,
                organization_id=organization_id,
            ).with_for_update().first()
            if job is not None and job.submission_id != submission.id:
                return jsonify({"error": "provisioning_job_scope_mismatch"}), 409
            if job is None:
                job = OnboardingProvisioningJob(
                    id=f"provision_{uuid.uuid4().hex[:20]}", tenant_id=submission.tenant_id,
                    organization_id=organization_id, submission_id=submission.id,
                    status="queued", attempt_count=0, cycle_number=1,
                    idempotency_key=f"onboarding-provision:{submission.id}",
                    created_at=now, updated_at=now,
                )
                session.add(job)
            elif job.status in {"queued", "processing"}:
                return jsonify({"application_status": submission.application_status,
                                "provisioning_status": submission.provisioning_status,
                                "provisioning_job_id": job.id, "status": job.status,
                                "attempt_count": job.attempt_count,
                                "cycle_number": job.cycle_number}), 202
            elif job.status == "completed":
                return jsonify({"application_status": submission.application_status,
                                "provisioning_status": submission.provisioning_status,
                                "provisioning_job_id": job.id, "status": job.status,
                                "attempt_count": job.attempt_count,
                                "cycle_number": job.cycle_number}), 200
            else:
                job.cycle_number += 1
                job.status = "queued"
                job.attempt_count = 0
                job.last_error_code = None
                job.completed_at = None
                job.started_at = None
                job.updated_at = now
            submission.application_status = "APPROVED"
            submission.provisioning_status = "PROVISIONING"
            from pesaguard.modules.audit.action_audit import ActionAuditRecord, persist_audit_event
            persist_audit_event(session, ActionAuditRecord(
                tenant_id=submission.tenant_id,
                actor=actor_id,
                actor_id=actor_id,
                actor_type="user",
                action="onboarding.provisioning_retry_queued",
                category="operations",
                outcome="success",
                severity="notice",
                resource_type="organization",
                resource_id=organization_id,
                correlation_id=submission.id,
                idempotency_key=f"onboarding-provisioning-retry:{job.id}:cycle:{job.cycle_number}",
                details={"provisioning_job_id": job.id, "cycle_number": job.cycle_number},
            ))
        return jsonify({"application_status": submission.application_status,
                        "provisioning_status": submission.provisioning_status,
                        "provisioning_job_id": job.id, "status": "queued",
                        "attempt_count": job.attempt_count,
                        "cycle_number": job.cycle_number}), 202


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
    expected_confirmation = f"{action.upper()} {organization_id}"
    confirmation = str(payload.get("confirmation") or "").strip()
    if confirmation != expected_confirmation:
        return jsonify({"error": "lifecycle_confirmation_required"}), 400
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
        lifecycle_event = TenantLifecycleEvent(
            id=f"tenant_lifecycle_{uuid.uuid4().hex[:20]}",
            tenant_id=organization.tenant_id,
            organization_id=organization.id,
            submission_id=submission.id if submission else None,
            event_type=event_type,
            reason=reason,
            actor_user_id=actor_id,
            created_at=_now(),
        )
        session.add(lifecycle_event)
        from pesaguard.modules.audit.action_audit import ActionAuditRecord, persist_audit_event

        persist_audit_event(
            session,
            ActionAuditRecord(
                tenant_id=organization.tenant_id,
                actor=actor_id,
                actor_id=actor_id,
                actor_type="user",
                action="platform_admin.organization_lifecycle_changed",
                category="security",
                outcome="success",
                severity="warning" if action != "reactivate" else "notice",
                resource_type="organization",
                resource_id=organization.id,
                idempotency_key=f"platform-admin-lifecycle:{lifecycle_event.id}",
                details={
                    "action": action,
                    "previous_status": current_status,
                    "new_status": status_map[action],
                    "reason": reason,
                    "lifecycle_event_id": lifecycle_event.id,
                },
            ),
        )
        email_queued = False
        owner = session.query(UserAccount).filter_by(
            id=organization.owner_user_id,
            tenant_id=organization.tenant_id,
            status="active",
        ).one_or_none() if organization.owner_user_id else None
        owner_attributes = owner.attributes if owner and isinstance(owner.attributes, dict) else {}
        if owner is not None and owner_attributes.get("email_verified") is True and str(owner.email or "").strip():
            from communications.email_catalog import queue_catalog_email_for_account

            changed_at = lifecycle_event.created_at
            notification = queue_catalog_email_for_account(
                session,
                key="organization_status_changed",
                tenant_id=organization.tenant_id,
                account=owner,
                event_id=lifecycle_event.id,
                event_timestamp=changed_at,
                template_variables={"organization_name": organization.name},
                details={
                    "organization_name": organization.name,
                    "organization_id": organization.id,
                    "previous_status": current_status,
                    "new_status": organization.status,
                    "change_timestamp": changed_at,
                    "permitted_reason": reason,
                    "impact_on_workspace_access_or_operations": (
                        "Workspace access has been restored."
                        if action == "reactivate"
                        else "Workspace access is restricted while this status is active."
                    ),
                    "support_link": public_url("/support"),
                    "required_action_if_any": (
                        "Contact PesaGuard support if access is not restored."
                        if action == "reactivate"
                        else "Contact PesaGuard support if you believe this change is incorrect."
                    ),
                },
            )
            if notification is None:
                logger.warning(
                    "Organization status email suppressed by communication policy (organization_id=%s).",
                    organization.id,
                )
            else:
                email_queued = True
        else:
            logger.warning(
                "Organization status email not queued (organization_id=%s reason=verified_owner_unavailable).",
                organization.id,
            )
        session.commit()
        return jsonify({
            "organization_id": organization.id,
            "status": organization.status,
            "email_notification_status": "queued" if email_queued else "not_queued",
        }), 200


@bp.get("/admin/verification-requests")
@require_auth("manage:all_tenants")
def list_verification_requests():
    try:
        limit = min(100, max(1, int(request.args.get("limit", "50"))))
        offset = max(0, int(request.args.get("offset", "0")))
    except ValueError:
        return jsonify({"error": "invalid_pagination"}), 400
    if offset > 100_000:
        return jsonify({"error": "invalid_pagination"}), 400
    status = str(request.args.get("status") or "").strip().upper()
    with _session_factory()() as session:
        query = session.query(
            OnboardingVerificationRequest,
            OnboardingSubmission,
            Organization,
        ).join(
            OnboardingSubmission,
            (OnboardingSubmission.id == OnboardingVerificationRequest.submission_id)
            & (OnboardingSubmission.tenant_id == OnboardingVerificationRequest.tenant_id),
        ).join(
            Organization,
            (Organization.id == OnboardingVerificationRequest.organization_id)
            & (Organization.tenant_id == OnboardingVerificationRequest.tenant_id),
        )
        query = query.filter(formal_review_eligible())
        if status:
            query = query.filter(OnboardingVerificationRequest.status == status)
        else:
            query = query.filter(
                OnboardingVerificationRequest.status.in_(
                    ("REQUESTED", "SUBMITTED", "UNDER_REVIEW", "SATISFIED", "REJECTED"),
                ),
            )
        total = query.count()
        rows = (
            query.order_by(OnboardingVerificationRequest.requested_at.desc())
            .offset(offset)
            .limit(limit)
            .all()
        )
        evidence_by_scope: dict[tuple[str, str], list[dict[str, Any]]] = {}
        scope_filters = [
            and_(
                OnboardingEvidenceDocument.tenant_id == item.tenant_id,
                OnboardingEvidenceDocument.organization_id == item.organization_id,
            )
            for item, _submission, _organization in rows
        ]
        if scope_filters:
            evidence_rows = session.query(OnboardingEvidenceDocument).filter(
                or_(*scope_filters),
                OnboardingEvidenceDocument.is_current.is_(True),
                OnboardingEvidenceDocument.storage_status == "stored",
            ).order_by(
                OnboardingEvidenceDocument.uploaded_at.asc(),
            ).all()
            for document in evidence_rows:
                scope = (document.tenant_id, document.organization_id)
                evidence_by_scope.setdefault(scope, []).append({
                    "id": document.id,
                    "document_type": document.document_type,
                    "file_name": document.file_name,
                    "version": document.version,
                    "verification_status": document.verification_status,
                    "uploaded_at": document.uploaded_at.isoformat(),
                })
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
                "application_reference": submission.application_reference,
                "application_status": submission.application_status,
                "organization_name": organization.name,
                "onboarding_method": submission.onboarding_method,
                "documents": evidence_by_scope.get(
                    (item.tenant_id, item.organization_id),
                    [],
                ),
            } for item, submission, organization in rows],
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
        verification_request = session.query(OnboardingVerificationRequest).filter_by(
            id=request_id,
        ).with_for_update().first()
        if verification_request is None:
            return jsonify({"error": "verification_request_not_found"}), 404
        if verification_request.status not in {"SUBMITTED", "UNDER_REVIEW"}:
            return jsonify({"error": "verification_request_not_reviewable"}), 409
        parent_is_submitted = session.query(OnboardingSubmission.id).filter_by(
            id=verification_request.submission_id,
            tenant_id=verification_request.tenant_id,
            organization_id=verification_request.organization_id,
        ).filter(formal_review_eligible()).first()
        if parent_is_submitted is None:
            return jsonify({"error": "application_not_found"}), 404
        documents = []
        verified_types = set()
        if decision == "satisfied":
            requirements = verification_request.requirements
            if not isinstance(requirements, list) or any(
                not isinstance(item, str)
                or not item.strip()
                or item.strip() not in ONBOARDING_EVIDENCE_TYPES
                for item in requirements
            ):
                return jsonify({"error": "verification_requirements_invalid"}), 409
            required_types = {
                item.strip()
                for item in requirements
                if isinstance(item, str) and item.strip()
            }
            if required_types:
                documents = session.query(OnboardingEvidenceDocument).filter(
                    OnboardingEvidenceDocument.tenant_id == verification_request.tenant_id,
                    OnboardingEvidenceDocument.organization_id == verification_request.organization_id,
                    OnboardingEvidenceDocument.document_type.in_(required_types),
                    OnboardingEvidenceDocument.is_current.is_(True),
                    OnboardingEvidenceDocument.storage_status == "stored",
                ).with_for_update().all()
                verified_types = {
                    document.document_type
                    for document in documents
                    if document.verification_status == "VERIFIED"
                }
                missing_types = sorted(required_types - verified_types)
                if missing_types:
                    return jsonify({
                        "error": "verification_evidence_not_verified",
                        "missing_document_types": missing_types,
                    }), 409
        verification_request.reviewer_user_id = actor_id
        verification_request.reviewed_at = _now()
        verification_request.status = {
            "under_review": "UNDER_REVIEW",
            "satisfied": "SATISFIED",
            "rejected": "REJECTED",
        }[decision]
        submission = session.query(OnboardingSubmission).filter_by(
            id=verification_request.submission_id,
            tenant_id=verification_request.tenant_id,
        ).with_for_update().first()
        if submission is not None:
            if decision == "satisfied":
                submission.organization_verification_status = "VERIFIED"
                submission.application_status = "UNDER_REVIEW"
                submission.review_status = "under_review"
                submission.status = "submitted"
                submission.customer_status_explanation = "Further verification was satisfied. The application remains under review."
            elif decision == "rejected":
                submission.organization_verification_status = "REJECTED"
                submission.customer_status_explanation = reason
            else:
                submission.organization_verification_status = "UNDER_REVIEW"
            submission.updated_at = _now()
            _event(
                session,
                tenant_id=submission.tenant_id,
                organization_id=submission.organization_id,
                submission_id=submission.id,
                event_type=f"verification_{decision}",
                idempotency_key=f"verification-{verification_request.id}:{decision}",
                actor_user_id=actor_id,
                from_status="ACTION_REQUIRED",
                to_status=verification_request.status,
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
                idempotency_key=f"verification-notify:{verification_request.id}:{decision}",
            )
            if decision == "satisfied":
                organization = session.query(Organization).filter_by(
                    id=submission.organization_id,
                    tenant_id=submission.tenant_id,
                ).one_or_none()
                owner_user_id = (
                    organization.owner_user_id
                    if organization is not None and organization.owner_user_id
                    else submission.requested_by_user_id
                )
                owner = session.query(UserAccount).filter_by(
                    id=owner_user_id,
                    tenant_id=submission.tenant_id,
                ).one_or_none()
                if organization is not None and owner is not None:
                    from communications.email_catalog import (
                        catalog_admin_action_url,
                        queue_catalog_email_for_platform_admins,
                    )

                    admin_review_link = catalog_admin_action_url(
                        "organization_awaiting_approval",
                        reference=submission.application_reference,
                    )
                    required_types = {
                        item.strip()
                        for item in verification_request.requirements
                        if isinstance(item, str) and item.strip()
                    }
                    verification_summary = (
                        f"{len(verified_types & required_types)}/{len(required_types)} "
                        "required document categories verified."
                        if required_types
                        else "No additional verification documents were required."
                    )
                    queued = queue_catalog_email_for_platform_admins(
                        session,
                        key="organization_awaiting_approval",
                        event_id=verification_request.id,
                        action_url=admin_review_link,
                        event_timestamp=_utc_isoformat(verification_request.reviewed_at),
                        idempotency_key_prefix=(
                            "email-catalog:organization-awaiting-approval:"
                            f"{verification_request.id}"
                        ),
                        template_variables={"organization_name": organization.name},
                        details={
                            "organization_name": organization.name,
                            "application_id": submission.application_reference,
                            "owner_information": (
                                f"{owner.username}"
                                + (f" ({owner.email.strip().lower()})" if owner.email else "")
                            ),
                            "verification_completion_status": "All required verification checks are satisfied.",
                            "document_review_summary": verification_summary,
                            "outstanding_requirements": (
                                "None; final organization approval is pending."
                            ),
                            "current_application_status": submission.application_status,
                            "submission_timestamp": _utc_isoformat(
                                verification_request.submitted_at
                                or submission.submitted_at
                                or submission.created_at
                            ),
                            "approval_action_link": admin_review_link,
                        },
                    )
                    if queued == 0:
                        logger.warning(
                            "No verified platform administrator received approval review catalog email "
                            "(verification_request_id=%s).",
                            verification_request.id,
                        )
        session.commit()
        return jsonify({
            "verification_request_id": verification_request.id,
            "status": verification_request.status,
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
        verification_request = (
            session.query(OnboardingVerificationRequest)
            .filter_by(tenant_id=tenant_id, submission_id=submission.id)
            .order_by(OnboardingVerificationRequest.requested_at.desc())
            .first()
        )
        if verification_request is None:
            return jsonify({"error": "verification_request_not_found"}), 404
        documents = session.query(OnboardingEvidenceDocument).filter(
            OnboardingEvidenceDocument.tenant_id == tenant_id,
            OnboardingEvidenceDocument.organization_id == submission.organization_id,
            OnboardingEvidenceDocument.is_current.is_(True),
        ).all()
        return jsonify({
            "application_reference": application_reference,
            "status": verification_request.status,
            "requirements": verification_request.requirements,
            "customer_message": verification_request.customer_message,
            "requested_at": verification_request.requested_at.isoformat(),
            "submitted_at": verification_request.submitted_at.isoformat() if verification_request.submitted_at else None,
            "documents": [{
                "id": document.id,
                "document_type": document.document_type,
                "file_name": document.file_name,
                "verification_status": document.verification_status,
                "uploaded_at": document.uploaded_at.isoformat(),
            } for document in documents],
        }), 200


@bp.post("/applications/<application_reference>/verification/submit")
@require_auth()
def submit_application_verification(application_reference: str):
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
        verification_request = (
            session.query(OnboardingVerificationRequest)
            .filter_by(tenant_id=tenant_id, submission_id=submission.id)
            .order_by(OnboardingVerificationRequest.requested_at.desc())
            .with_for_update()
            .first()
        )
        if verification_request is None:
            return jsonify({"error": "verification_request_not_found"}), 404
        if verification_request.status not in {"REQUESTED", "REJECTED"}:
            return jsonify({"error": "verification_not_resubmittable"}), 409
        required_types = {
            str(item).strip().lower()
            for item in verification_request.requirements
            if isinstance(item, str) and str(item).strip()
        }
        evidence_documents = session.query(OnboardingEvidenceDocument).filter(
                OnboardingEvidenceDocument.tenant_id == tenant_id,
                (
                    (OnboardingEvidenceDocument.organization_id == submission.organization_id)
                    | (OnboardingEvidenceDocument.organization_id.is_(None))
                ),
                OnboardingEvidenceDocument.is_current.is_(True),
                OnboardingEvidenceDocument.storage_status == "stored",
                OnboardingEvidenceDocument.verification_status.in_({
                    "UPLOADED",
                    "UNDER_REVIEW",
                    "VERIFIED",
                }),
            ).all()
        available_types = {row.document_type for row in evidence_documents}
        missing = sorted(required_types - available_types)
        if missing:
            return jsonify({
                "error": "verification_evidence_required",
                "missing_document_types": missing,
            }), 400
        verification_request.status = "SUBMITTED"
        verification_request.submitted_at = _now()
        submission.application_status = "UNDER_REVIEW"
        submission.organization_verification_status = "UNDER_REVIEW"
        submission.review_status = "under_review"
        submission.status = "submitted"
        submission.customer_status_explanation = "Further verification evidence was submitted and is under review."
        submission.updated_at = _now()
        _event(
            session,
            tenant_id=tenant_id,
            organization_id=submission.organization_id,
            submission_id=submission.id,
            event_type="verification_evidence_submitted",
            idempotency_key=f"verification-evidence-submitted:{verification_request.id}",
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
            idempotency_key=f"verification-evidence-notify:{verification_request.id}",
        )
        pending_documents = [
            document
            for document in evidence_documents
            if document.document_type in required_types
            and document.verification_status != "VERIFIED"
        ]
        organization = session.query(Organization).filter_by(
            id=submission.organization_id,
            tenant_id=submission.tenant_id,
        ).one_or_none()
        if pending_documents and organization is not None:
            from communications.email_catalog import (
                catalog_admin_action_url,
                queue_catalog_email_for_platform_admins,
            )

            admin_review_link = catalog_admin_action_url("documents_awaiting_review")
            submission_event_id = (
                f"{verification_request.id}:"
                f"{verification_request.submitted_at.astimezone(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')}"
            )
            queued = queue_catalog_email_for_platform_admins(
                session,
                key="documents_awaiting_review",
                event_id=submission_event_id,
                action_url=admin_review_link,
                event_timestamp=_utc_isoformat(verification_request.submitted_at),
                idempotency_key_prefix=(
                    f"email-catalog:documents-awaiting-review:{submission_event_id}"
                ),
                template_variables={"organization_name": organization.name},
                details={
                    "organization_name": organization.name,
                    "application_id": submission.application_reference,
                    "document_count": len(pending_documents),
                    "document_categories": sorted({
                        document.document_type for document in pending_documents
                    }),
                    "upload_timestamps": [
                        f"{document.document_type}: {document.uploaded_at.isoformat()}"
                        for document in pending_documents
                    ],
                    "verification_status": "Submitted; admin verification is pending.",
                    "pending_review_items": sorted({
                        document.document_type for document in pending_documents
                    }),
                    "assigned_reviewer": "Unassigned; queued for authorized review.",
                    "admin_review_link": admin_review_link,
                },
            )
            if queued == 0:
                logger.warning(
                    "No verified platform administrator received document review catalog email "
                    "(verification_request_id=%s).",
                    verification_request.id,
                )
        session.commit()
        return jsonify({
            "application_reference": application_reference,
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
                submission.application_status = "UNDER_REVIEW"
                submission.review_status = "under_review"
                submission.status = "submitted"
                submission.customer_status_explanation = "The appeal outcome requires a further application review."
                submission.updated_at = _now()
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
            if organization is not None and organization.status == "active":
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
        if membership is None or organization is None or organization.status != "active":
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
        attributes = dict(account.attributes or {})
        def access_resolution(destination: str, code: str, **details):
            return jsonify({
                "destination": destination,
                "code": code,
                **details,
            }), 200

        if account.status in {
            "disabled",
            "suspended",
            "deactivated",
            "deletion_pending",
            "deleted",
        }:
            return access_resolution(
                "account_disabled",
                f"ACCOUNT_{str(account.status).upper()}",
            )
        if attributes.get("account_disabled", False) or getattr(account, "status", None) == "disabled":
            return access_resolution("account_disabled", "ACCOUNT_DISABLED")
        if not attributes.get("email_verified", False):
            return access_resolution("email_verification", "EMAIL_UNVERIFIED")

        active_memberships = session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id,
            user_id=user_id,
            active=True,
        ).all()
        if len(active_memberships) > 1 and not str(attributes.get("organization_id") or "").strip():
            return access_resolution(
                "tenant_selection",
                "MULTIPLE_ACTIVE_TENANTS",
                organization_ids=[row.organization_id for row in active_memberships],
            )

        organization_id = str(attributes.get("organization_id") or "").strip()
        membership = None
        organization = None
        submission = None
        active_memberships = session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id,
            user_id=user_id,
            active=True,
        ).all()
        active_organization_ids = {
            row.organization_id for row in active_memberships
            if session.query(Organization.status).filter_by(
                id=row.organization_id,
                tenant_id=tenant_id,
            ).scalar() == "active"
        }
        if len(active_organization_ids) > 1 and organization_id not in active_organization_ids:
            return access_resolution(
                "tenant_selection",
                "MULTIPLE_ACTIVE_TENANTS",
                tenant_ids=sorted(active_organization_ids),
            )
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
            ).order_by(OnboardingSubmission.created_at.desc(), OnboardingSubmission.id.desc()).first()

        if membership is not None and not membership.active:
            return access_resolution("membership_revoked", "MEMBERSHIP_REVOKED")
        if organization is not None and organization.status in {"suspended", "deactivated", "terminated"}:
            return access_resolution("suspended_tenant", f"TENANT_{organization.status.upper()}")
        if membership is not None and membership.active and attributes.get("onboarding_completed") is True:
            approval_code = _workspace_approval_code(organization, submission, user_id)
            if approval_code is not None:
                return access_resolution("dashboard", approval_code)
        if submission is not None:
            delivery = pending_applicant_submission_delivery(session, submission)
            status = applicant_status_during_delivery(
                submission, delivery, previously_completed=attributes.get("onboarding_completed") is True,
            ) or submission.application_status
            if status in {"DRAFT", "INVITED", "IN_PROGRESS"}:
                return access_resolution("onboarding", delivery or "ONBOARDING_INCOMPLETE")
            if status in {"WITHDRAWN", "CANCELED", "CANCELLED"}:
                return access_resolution("application_status", status)
            appeal = session.query(OnboardingAppeal).filter_by(
                tenant_id=tenant_id,
                original_submission_id=submission.id,
            ).order_by(OnboardingAppeal.submitted_at.desc()).first()
            if appeal is not None and appeal.status in {"SUBMITTED", "UNDER_REVIEW"}:
                return access_resolution("appeal_pending", appeal.status, appeal_id=appeal.id)
            appeal = session.query(OnboardingAppeal).filter_by(
                tenant_id=tenant_id,
                original_submission_id=submission.id,
            ).order_by(OnboardingAppeal.submitted_at.desc()).first()
            if appeal is not None and appeal.status in {"SUBMITTED", "UNDER_REVIEW"}:
                return access_resolution("appeal_pending", appeal.status, appeal_id=appeal.id)
            if status in {"SUBMITTED", "UNDER_REVIEW", "PROVISIONING"}:
                return access_resolution("application_status", status)
            if status == "ACTION_REQUIRED":
                verification_request = session.query(OnboardingVerificationRequest).filter_by(
                    tenant_id=tenant_id,
                    submission_id=submission.id,
                ).order_by(OnboardingVerificationRequest.requested_at.desc()).first()
                if (
                    verification_request is not None
                    and verification_request.status in {"REQUESTED", "SUBMITTED", "UNDER_REVIEW", "REJECTED"}
                ):
                    return access_resolution(
                        "further_verification",
                        verification_request.status,
                        verification_request_id=verification_request.id,
                    )
                if submission.organization_verification_status == "ACTION_REQUIRED":
                    return access_resolution("further_verification", "FURTHER_VERIFICATION")
                return access_resolution("changes_requested", status)
            if status == "REJECTED":
                decision = session.query(OnboardingApplicationDecision).filter_by(
                    tenant_id=tenant_id,
                    submission_id=submission.id,
                    decision="reject",
                ).order_by(OnboardingApplicationDecision.decided_at.desc()).first()
                return access_resolution(
                    "rejected_application",
                    status,
                    reapplication_allowed=bool(decision and decision.reapplication_allowed),
                    appeal_allowed=bool(decision and decision.appeal_allowed),
                    appeal_deadline=decision.appeal_deadline.isoformat() if decision and decision.appeal_deadline else None,
                    customer_reason=decision.customer_reason if decision else submission.customer_status_explanation,
                )
            if status in {"APPROVED", "PROVISIONING_FAILED"}:
                return access_resolution("activation_status", status)
            if status == "ACTIVE":
                if membership is None or not membership.active:
                    return access_resolution("membership_revoked", "MEMBERSHIP_REQUIRED")
                if submission.provisioning_status != "ACTIVE":
                    return access_resolution("activation_status", "WORKSPACE_NOT_PROVISIONED")
                if submission.organization_verification_status not in {"VERIFIED", "NOT_REQUIRED"}:
                    return access_resolution("pending_admin_approval", "ADMIN_APPROVAL_REQUIRED")
                if organization is None or organization.status != "active":
                    return access_resolution("activation_status", "WORKSPACE_NOT_ACTIVE")
                return access_resolution("onboarding", "ONBOARDING_INCOMPLETE")
        if not attributes.get("onboarding_completed", False):
            return access_resolution("onboarding", "ONBOARDING_INCOMPLETE")
        if organization is None:
            return access_resolution("account_setup", "NO_MEMBERSHIP")
        if membership is None or not membership.active:
            return access_resolution("membership_revoked", "MEMBERSHIP_REQUIRED")
        if organization.status != "active":
            return access_resolution("activation_status", "WORKSPACE_NOT_ACTIVE")
        return access_resolution("pending_admin_approval", "ADMIN_APPROVAL_REQUIRED")


@bp.get("/mpesa-status")
@require_auth()
def onboarding_mpesa_status():
    from pesaguard_backend_pipeline.models import PaymentProvider

    principal = _principal()
    tenant_id = _tenant_id(principal)
    user_id = _user_id(principal)
    with _session_factory()() as session:
        account = session.query(UserAccount).filter_by(
            id=user_id,
            tenant_id=tenant_id,
        ).one_or_none()
        if account is None:
            return jsonify({"error": "account_not_found"}), 404
        attributes = account.attributes if isinstance(account.attributes, dict) else {}
        organization_id = attributes.get("organization_id")
        if not isinstance(organization_id, str) or not organization_id.strip():
            return jsonify({
                "status": "NOT_CONFIGURED",
                "optional": True,
                "updated_at": None,
            }), 200
        organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).one_or_none()
        if organization is None:
            return jsonify({"error": "organization_not_found"}), 404
        if organization.owner_user_id != user_id:
            membership = session.query(OrganizationMembership.id).filter_by(
                tenant_id=tenant_id,
                organization_id=organization_id,
                user_id=user_id,
                active=True,
            ).first()
            if membership is None:
                return jsonify({"error": "organization_access_denied"}), 403
        providers = session.query(PaymentProvider).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            provider_type="mpesa",
        ).order_by(PaymentProvider.updated_at.desc()).all()
        updated_at = providers[0].updated_at if providers else None
        if not providers:
            status = "NOT_CONFIGURED"
        elif any(provider.health_status == "degraded" for provider in providers):
            status = "DEGRADED"
        elif any(provider.connection_status == "failed" for provider in providers):
            status = "VALIDATION_FAILED"
        elif any(
            provider.connection_status == "validating"
            or provider.status == "validating"
            for provider in providers
        ):
            status = "VALIDATING"
        elif any(
            provider.status == "active" and provider.connection_status == "connected"
            for provider in providers
        ):
            status = "CONNECTED"
        else:
            status = "CONFIGURATION_SUBMITTED"
        response = jsonify({
            "status": status,
            "optional": True,
            "updated_at": updated_at.isoformat() if updated_at else None,
        })
        response.headers["Cache-Control"] = "private, no-store"
        return response, 200


def _create_onboarding_restart_draft(
    session,
    *,
    previous: OnboardingSubmission,
    organization: Organization,
    tenant_id: str,
    user_id: str,
    now: datetime,
    policy_snapshot: dict[str, Any],
    customer_status_explanation: str,
) -> OnboardingSubmission:
    new_reference = f"PG-{now:%Y%m%d}-{uuid.uuid4().hex[:12].upper()}"
    new_id = f"onboard_submission_{uuid.uuid4().hex[:20]}"
    workflow_id = f"approval_{uuid.uuid4().hex[:16]}"
    session.add(OrganizationApproval(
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
            "previous_application_reference": previous.application_reference,
        },
        created_at=now,
    ))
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
        customer_status_explanation=customer_status_explanation,
        invitation_id=previous.invitation_id,
        assisted_case_id=previous.assisted_case_id,
        metadata_json={"previous_application_reference": previous.application_reference},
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
        policy_snapshot=json.dumps(policy_snapshot, sort_keys=True, separators=(",", ":")),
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
    return new_submission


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

        new_submission = _create_onboarding_restart_draft(
            session,
            previous=previous,
            organization=organization,
            tenant_id=tenant_id,
            user_id=user_id,
            now=now,
            policy_snapshot={
                "reapplication_allowed": True,
                "previous_application": application_reference,
            },
            customer_status_explanation="Start a new application after the previous rejection.",
        )
        session.commit()
        return jsonify({
            "application_reference": new_submission.application_reference,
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
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "invalid_withdrawal_request"}), 400
    raw_reason = payload.get("reason", "")
    if not isinstance(raw_reason, str) or len(raw_reason) > 1000:
        return jsonify({"error": "invalid_withdrawal_reason"}), 400
    withdrawal_reason = raw_reason.strip() or None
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
        organization = session.query(Organization).filter_by(
            id=submission.organization_id,
            tenant_id=tenant_id,
        ).with_for_update().first()
        if organization is None or organization.owner_user_id != user_id:
            return jsonify({"error": "application_not_found"}), 404

        existing_restart = session.query(OnboardingReapplication).filter_by(
            tenant_id=tenant_id,
            previous_submission_id=submission.id,
        ).order_by(OnboardingReapplication.created_at.desc()).first()
        if submission.application_status == "WITHDRAWN" and existing_restart is not None:
            restarted_submission = session.query(OnboardingSubmission).filter_by(
                id=existing_restart.new_submission_id,
                tenant_id=tenant_id,
                organization_id=organization.id,
            ).one_or_none()
            if restarted_submission is None:
                logger.error(
                    "Application restart record is incomplete (submission_id=%s).",
                    submission.id,
                )
                return jsonify({"error": "application_restart_unavailable"}), 503
            # An acknowledged withdrawal is immutable even if the replacement
            # application has progressed. Never create another draft on replay.
            return jsonify({
                "application_reference": submission.application_reference,
                "status": "WITHDRAWN",
                "new_application_reference": restarted_submission.application_reference,
            }), 200

        if submission.application_status not in {
            "DRAFT",
            "SUBMITTED",
            "UNDER_REVIEW",
            "ACTION_REQUIRED",
            "WITHDRAWN",
        }:
            return jsonify({"error": "application_not_withdrawable"}), 409

        now = _now()
        owner = session.query(UserAccount).filter_by(
            id=user_id,
            tenant_id=tenant_id,
        ).one_or_none()
        if owner is None:
            return jsonify({"error": "application_not_found"}), 404

        submission_id = submission.id
        previous_status = submission.application_status
        if previous_status != "WITHDRAWN":
            submission.application_status = "WITHDRAWN"
            submission.review_status = "withdrawn"
            submission.updated_at = now
            organization.status = "withdrawn"
            organization.updated_at = now
            workflow = session.query(OrganizationApproval).filter_by(
                id=submission.activation_workflow_id,
                tenant_id=tenant_id,
                organization_id=organization.id,
            ).with_for_update().one_or_none()
            if workflow is not None:
                workflow.status = "cancelled"
                workflow.approver_id = user_id
                workflow.reason = withdrawal_reason or "Application withdrawn by applicant."
                workflow.reviewed_at = now
            for information_request in session.query(OnboardingInformationRequest).filter(
                OnboardingInformationRequest.tenant_id == tenant_id,
                OnboardingInformationRequest.submission_id == submission.id,
                OnboardingInformationRequest.status.in_(("open", "responded")),
            ).with_for_update().all():
                information_request.status = "cancelled"
            for verification_request in session.query(OnboardingVerificationRequest).filter(
                OnboardingVerificationRequest.tenant_id == tenant_id,
                OnboardingVerificationRequest.submission_id == submission.id,
                OnboardingVerificationRequest.status.in_(
                    ("REQUESTED", "SUBMITTED", "UNDER_REVIEW"),
                ),
            ).with_for_update().all():
                verification_request.status = "CANCELLED"
            for provisioning_job in session.query(OnboardingProvisioningJob).filter_by(
                tenant_id=tenant_id,
                organization_id=organization.id,
                submission_id=submission.id,
                status="queued",
            ).with_for_update().all():
                provisioning_job.status = "cancelled"
                provisioning_job.last_error_code = "application_withdrawn"
                provisioning_job.updated_at = now
                provisioning_job.completed_at = now
            audit_details = {
                "application_reference": submission.application_reference,
                "previous_status": previous_status,
                "new_status": "WITHDRAWN",
                "reason": withdrawal_reason,
                "withdrawn_at": now.isoformat(),
            }
            session.add(AuditEvent(
                id=f"application_withdrawal_{uuid.uuid4().hex[:20]}",
                tenant_id=tenant_id,
                event_key=f"application-withdrawal:{submission.id}",
                event_type="application_withdrawn",
                aggregate_type="onboarding_submission",
                aggregate_id=submission.id,
                actor=user_id,
                payload_hash=hashlib.sha256(
                    json.dumps(
                        audit_details,
                        sort_keys=True,
                        separators=(",", ":"),
                    ).encode("utf-8")
                ).hexdigest(),
                details=audit_details,
                created_at=now,
            ))
            _event(
                session,
                tenant_id=tenant_id,
                organization_id=submission.organization_id,
                submission_id=submission.id,
                event_type="application_withdrawn",
                idempotency_key=f"application-withdrawn:{submission.id}",
                actor_user_id=user_id,
                from_status=previous_status,
                to_status="WITHDRAWN",
                visibility="customer",
                details={"reason": withdrawal_reason},
            )

        try:
            new_submission = _create_onboarding_restart_draft(
                session,
                previous=submission,
                organization=organization,
                tenant_id=tenant_id,
                user_id=user_id,
                now=now,
                policy_snapshot={
                    "restart_reason": "applicant_withdrawal",
                    "previous_application": application_reference,
                },
                customer_status_explanation="Start a new application after withdrawing the previous application.",
            )
            # Flush withdrawal, audit, and restart state before opening savepoints.
            # SQLAlchemy flushes pending changes on begin_nested(); a core write
            # failure must abort the withdrawal, not be treated as a mail failure.
            session.flush()
            from communications.email_catalog import (
                catalog_admin_action_url,
                queue_catalog_email_for_account,
                queue_catalog_email_for_platform_admins,
            )

            # Notification construction and outbox writes are independent of
            # accepting the withdrawal and of each other. The normal outbox
            # worker still delivers any successfully queued notice.
            try:
                with session.begin_nested():
                    notification = queue_catalog_email_for_account(
                        session,
                        key="organization_application_withdrawn",
                        tenant_id=tenant_id,
                        account=owner,
                        event_id=submission.id,
                        event_timestamp=now,
                        idempotency_key=f"application-withdrawn-email:{submission.id}",
                        action_url=app_url("/onboarding"),
                        details={
                            "organization_name": organization.name,
                            "application_reference": submission.application_reference,
                            "new_application_reference": new_submission.application_reference,
                            "withdrawal_timestamp": now,
                        },
                    )
                    if notification is None:
                        logger.warning(
                            "Application withdrawal receipt was not queued (submission_id=%s).",
                            submission_id,
                        )
            except (SQLAlchemyError, ValueError, RuntimeError) as error:
                logger.warning(
                    "Application withdrawal receipt could not be queued "
                    "(submission_id=%s error_type=%s).",
                    submission_id,
                    type(error).__name__,
                )
            try:
                with session.begin_nested():
                    admin_action_url = catalog_admin_action_url(
                        "application_withdrawal_admin_notice",
                        reference=submission.application_reference,
                    )
                    notified_admins = queue_catalog_email_for_platform_admins(
                        session,
                        key="application_withdrawal_admin_notice",
                        event_id=submission.id,
                        action_url=admin_action_url,
                        event_timestamp=now,
                        idempotency_key_prefix=f"application-withdrawn-admin:{submission.id}",
                        template_variables={"organization_name": organization.name},
                        details={
                            "organization_name": organization.name,
                            "application_reference": submission.application_reference,
                            "previous_status": previous_status,
                            "withdrawal_timestamp": now,
                            "reason": withdrawal_reason or "No reason provided.",
                        },
                    )
                    if notified_admins < 1:
                        logger.warning(
                            "Application withdrawal has no eligible platform admin email recipient (submission_id=%s).",
                            submission_id,
                        )
            except (SQLAlchemyError, ValueError, RuntimeError) as error:
                logger.warning(
                    "Application withdrawal Admin notice could not be queued "
                    "(submission_id=%s error_type=%s).",
                    submission_id,
                    type(error).__name__,
                )
            response = jsonify({
                "application_reference": submission.application_reference,
                "status": "WITHDRAWN",
                "new_application_reference": new_submission.application_reference,
            })
            # Prepare the acknowledgement before commit: ORM objects may be
            # expired after commit, and reloading them must not turn success into an error.
            session.commit()
        except (SQLAlchemyError, ValueError) as error:
            session.rollback()
            logger.error(
                "Application withdrawal could not be completed (submission_id=%s error_type=%s).",
                submission_id,
                type(error).__name__,
            )
            return jsonify({"error": "application_withdrawal_unavailable"}), 503

        return response, 200


@bp.post("/admin/applications/<application_reference>/reopen")
@require_auth("manage:all_tenants")
def reopen_withdrawn_application(application_reference: str):
    actor = _principal()
    actor_id = _user_id(actor)
    payload = request.get_json(silent=True)
    reason = str(payload.get("reason") or "").strip() if isinstance(payload, dict) else ""
    if not reason or len(reason) > 1000:
        return jsonify({"error": "invalid_reopen_reason"}), 400
    if not AuthRBAC.has_role(actor, "super-admin"):
        return jsonify({"error": "reopen_not_authorized"}), 403
    with _session_factory()() as session:
        try:
            with session.begin():
                submission = session.query(OnboardingSubmission).filter_by(
                    application_reference=application_reference,
                ).filter(formal_review_eligible()).with_for_update().one_or_none()
                if submission is None:
                    return jsonify({"error": "application_not_found"}), 404
                if submission.application_status != "WITHDRAWN":
                    return jsonify({"error": "application_not_withdrawn"}), 409
                restart = session.query(OnboardingReapplication).filter_by(
                    tenant_id=submission.tenant_id,
                    previous_submission_id=submission.id,
                ).with_for_update().one_or_none()
                if restart is not None:
                    draft = session.query(OnboardingSubmission).filter_by(
                        id=restart.new_submission_id,
                        tenant_id=submission.tenant_id,
                    ).with_for_update().one_or_none()
                    if draft is None or draft.application_status != "DRAFT":
                        return jsonify({"error": "application_restart_already_in_progress"}), 409
                    draft.application_status = "EXPIRED"
                    draft.status = "rejected"
                    draft.updated_at = _now()
                    _event(
                        session,
                        tenant_id=submission.tenant_id,
                        organization_id=submission.organization_id,
                        submission_id=draft.id,
                        event_type="restart_draft_closed_for_application_reopening",
                        idempotency_key=f"application-reopen-close-restart:{submission.id}",
                        actor_user_id=actor_id,
                        from_status="DRAFT",
                        to_status="EXPIRED",
                        visibility="internal",
                        details={"reason": reason},
                    )
                organization = session.query(Organization).filter_by(
                    id=submission.organization_id,
                    tenant_id=submission.tenant_id,
                ).with_for_update().one_or_none()
                if organization is None:
                    return jsonify({"error": "application_not_found"}), 404
                now = _now()
                previous_status = "WITHDRAWN"
                submission.application_status = "UNDER_REVIEW"
                submission.review_status = "under_review"
                submission.status = "submitted"
                submission.assigned_reviewer_id = actor_id
                submission.updated_at = now
                organization.status = "pending_verification"
                organization.updated_at = now
                workflow = session.query(OrganizationApproval).filter_by(
                    id=submission.activation_workflow_id,
                    tenant_id=submission.tenant_id,
                    organization_id=organization.id,
                ).with_for_update().one_or_none()
                if workflow is not None:
                    workflow.status = "under_review"
                    workflow.approver_id = actor_id
                    workflow.reason = reason
                    workflow.reviewed_at = now
                audit_details = {
                    "application_reference": submission.application_reference,
                    "previous_status": previous_status,
                    "new_status": "UNDER_REVIEW",
                    "reason": reason,
                    "reopened_at": now.isoformat(),
                }
                session.add(AuditEvent(
                    id=f"application_reopen_{uuid.uuid4().hex[:20]}",
                    tenant_id=submission.tenant_id,
                    event_key=f"application-reopen:{submission.id}:{uuid.uuid4().hex}",
                    event_type="application_reopened",
                    aggregate_type="onboarding_submission",
                    aggregate_id=submission.id,
                    actor=actor_id,
                    payload_hash=hashlib.sha256(
                        json.dumps(
                            audit_details,
                            sort_keys=True,
                            separators=(",", ":"),
                        ).encode("utf-8")
                    ).hexdigest(),
                    details=audit_details,
                    created_at=now,
                ))
                _event(
                    session,
                    tenant_id=submission.tenant_id,
                    organization_id=organization.id,
                    submission_id=submission.id,
                    event_type="application_reopened",
                    idempotency_key=f"application-reopened:{submission.id}:{uuid.uuid4().hex}",
                    actor_user_id=actor_id,
                    from_status=previous_status,
                    to_status="UNDER_REVIEW",
                    visibility="customer",
                    details={"reason": reason},
                )
        except SQLAlchemyError as error:
            session.rollback()
            logger.error(
                "Withdrawn application could not be reopened (application_reference=%s error_type=%s).",
                application_reference,
                type(error).__name__,
            )
            return jsonify({"error": "application_reopen_unavailable"}), 503
    return jsonify({
        "application_reference": application_reference,
        "status": "UNDER_REVIEW",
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
        items = query.order_by(
            OnboardingInAppNotification.created_at.desc(),
        ).offset(offset).limit(limit).all()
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
