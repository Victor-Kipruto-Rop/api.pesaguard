"""Persistence and reviewer workflow for organization verification."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from models import (
    Organization,
    OrganizationMembership,
    OrganizationVerificationCase,
    OrganizationVerificationCheck,
    OrganizationVerificationReview,
    UserAccount,
)
from organization_verification import VerificationCheck, decide_case_status, validate_case_transition


POLICY_VERSION = "2026-10-20.1"
_CHECK_REASON_CODES = {
    "business_registry": "registry_provider_not_configured",
    "registration_exemption_review": "manual_review_required",
    "business_email_control": "email_delivery_provider_not_configured",
    "business_phone_control": "sms_delivery_provider_not_configured",
    "website_domain_control": "domain_challenge_not_configured",
}


def _required_checks(organization: Organization) -> List[str]:
    settings = organization.settings or {}
    registration_status = str(settings.get("registration_status", "")).strip().casefold()
    checks = ["business_email_control", "business_phone_control"]
    if registration_status == "yes":
        checks.append("business_registry")
    elif registration_status in {"no", "in progress"}:
        checks.append("registration_exemption_review")
    else:
        checks.append("business_registry")
    return checks


def _all_check_types(organization: Organization) -> List[str]:
    checks = _required_checks(organization)
    if str((organization.settings or {}).get("business_website", "")).strip():
        checks.append("website_domain_control")
    return checks


def _as_policy_checks(rows: List[OrganizationVerificationCheck]) -> List[VerificationCheck]:
    return [
        VerificationCheck(
            check_type=row.check_type,
            status=row.status,
            required=row.required,
            reason_code=row.reason_code,
            evidence_reference=row.evidence_reference,
            authoritative=row.authoritative,
            failure_confirmed=row.failure_confirmed,
        )
        for row in rows
    ]


def create_case(
    session: Session,
    organization: Organization,
    submitted_by: str,
    idempotency_key: Optional[str] = None,
) -> OrganizationVerificationCase:
    existing = session.query(OrganizationVerificationCase).filter_by(
        tenant_id=organization.tenant_id,
        organization_id=organization.id,
    ).with_for_update().first()
    if existing is not None:
        if idempotency_key and existing.idempotency_key not in {None, idempotency_key}:
            raise ValueError("A verification case already exists for this organization.")
        return existing

    case = OrganizationVerificationCase(
        id=f"orgv_{uuid.uuid4().hex}",
        tenant_id=organization.tenant_id,
        organization_id=organization.id,
        status="pending",
        policy_version=POLICY_VERSION,
        submitted_by=submitted_by,
        idempotency_key=idempotency_key,
        request_hash=hashlib.sha256(
            f"{organization.id}:{organization.tenant_id}:{POLICY_VERSION}".encode("utf-8")
        ).hexdigest(),
    )
    session.add(case)
    session.flush()

    required_checks = set(_required_checks(organization))
    for check_type in _all_check_types(organization):
        needs_review = check_type == "registration_exemption_review"
        session.add(OrganizationVerificationCheck(
            id=f"orgvc_{uuid.uuid4().hex}",
            tenant_id=organization.tenant_id,
            case_id=case.id,
            check_type=check_type,
            status="review_required" if needs_review else "unavailable",
            required=check_type in required_checks,
            provider=None,
            reason_code=_CHECK_REASON_CODES[check_type],
        ))
    session.flush()
    case.status = decide_case_status(_as_policy_checks(
        session.query(OrganizationVerificationCheck)
        .filter_by(tenant_id=organization.tenant_id, case_id=case.id)
        .all()
    ))
    case.updated_at = datetime.now(timezone.utc)
    return case


def get_case(
    session: Session,
    tenant_id: str,
    organization_id: str,
) -> Optional[OrganizationVerificationCase]:
    return session.query(OrganizationVerificationCase).filter_by(
        tenant_id=tenant_id,
        organization_id=organization_id,
    ).first()


def tenant_verification_status(session: Session, tenant_id: str) -> Optional[str]:
    """Return the first blocking organization status; legacy tenants without org rows remain unaffected."""
    organizations = (
        session.query(Organization)
        .filter_by(tenant_id=tenant_id)
        .order_by(Organization.id.asc())
        .all()
    )
    for organization in organizations:
        case = get_case(session, tenant_id, organization.id)
        if case is None or case.status != "verified":
            return case.status if case is not None else "not_started"
    return None


def tenant_dashboard_access_status(
    session: Session,
    tenant_id: str,
    user_id: str,
) -> Optional[str]:
    """Return a blocking status unless this user belongs to an approved organization."""
    organizations = (
        session.query(Organization)
        .filter_by(tenant_id=tenant_id)
        .all()
    )
    if not organizations:
        account = session.query(UserAccount).filter_by(
            id=user_id,
            tenant_id=tenant_id,
        ).first()
        attributes = account.attributes if account and isinstance(account.attributes, dict) else {}
        onboarding = attributes.get("onboarding")
        if not isinstance(onboarding, dict):
            onboarding = {}
        return "not_started" if onboarding.get("required") is True else None

    memberships = (
        session.query(OrganizationMembership)
        .filter_by(tenant_id=tenant_id, user_id=user_id, active=True)
        .all()
    )
    member_organization_ids = {membership.organization_id for membership in memberships}
    member_organizations = [
        organization for organization in organizations
        if organization.id in member_organization_ids
    ]
    if not member_organizations:
        return "membership_required"

    for organization in member_organizations:
        case = get_case(session, tenant_id, organization.id)
        if case is None:
            return "not_started"
        if case.status != "verified":
            return case.status
    return None


def get_case_checks(
    session: Session,
    case: OrganizationVerificationCase,
) -> List[OrganizationVerificationCheck]:
    return (
        session.query(OrganizationVerificationCheck)
        .filter_by(tenant_id=case.tenant_id, case_id=case.id)
        .order_by(OrganizationVerificationCheck.check_type.asc())
        .all()
    )


def customer_status(case: OrganizationVerificationCase, checks: List[OrganizationVerificationCheck]) -> Dict[str, Any]:
    public_reasons = {
        "registry_provider_not_configured": "Organization registry checks are not available yet.",
        "manual_review_required": "This organization needs a manual registration review.",
        "email_delivery_provider_not_configured": "Business email verification is not available yet.",
        "sms_delivery_provider_not_configured": "Business phone verification is not available yet.",
        "domain_challenge_not_configured": "Website ownership checks are not available yet.",
    }
    return {
        "status": case.status,
        "policy_version": case.policy_version,
        "checks": [
            {
                "type": check.check_type,
                "status": check.status,
                "required": check.required,
                "message": public_reasons.get(check.reason_code, "Verification status updated."),
            }
            for check in checks
        ],
        "updated_at": case.updated_at.isoformat() if case.updated_at else None,
    }


def list_review_cases(session: Session, tenant_id: str, limit: int = 50) -> List[OrganizationVerificationCase]:
    bounded_limit = min(max(limit, 1), 100)
    return (
        session.query(OrganizationVerificationCase)
        .filter(
            OrganizationVerificationCase.tenant_id == tenant_id,
            OrganizationVerificationCase.status.in_(
                ["pending", "in_progress", "review_required", "verification_unavailable", "expired"]
            ),
        )
        .order_by(OrganizationVerificationCase.created_at.asc())
        .limit(bounded_limit)
        .all()
    )


def record_review(
    session: Session,
    case: OrganizationVerificationCase,
    reviewer_user_id: str,
    decision: str,
    reason: str,
    evidence_source: Optional[str] = None,
    evidence_reference: Optional[str] = None,
    idempotency_key: Optional[str] = None,
) -> OrganizationVerificationCase:
    if reviewer_user_id == case.submitted_by:
        raise PermissionError("A case submitter cannot review their own organization.")
    if decision not in {"approve", "reject", "request_changes"}:
        raise ValueError("Review decision is invalid.")
    normalized_reason = reason.strip() if isinstance(reason, str) else ""
    normalized_source = evidence_source.strip() if isinstance(evidence_source, str) else ""
    normalized_reference = evidence_reference.strip() if isinstance(evidence_reference, str) else ""
    if not normalized_reason or len(normalized_reason) > 2000:
        raise ValueError("A review reason of at most 2000 characters is required.")
    if decision in {"approve", "reject"} and (not normalized_source or not normalized_reference):
        raise ValueError("A review evidence source and reference are required.")
    if len(normalized_source) > 128 or len(normalized_reference) > 512:
        raise ValueError("Review evidence fields exceed their maximum length.")
    if idempotency_key is not None:
        idempotency_key = idempotency_key.strip()
        if not idempotency_key or len(idempotency_key) > 255:
            raise ValueError("Idempotency-Key must contain 1 to 255 characters.")
        request_hash = hashlib.sha256(json.dumps({
            "decision": decision,
            "reason": normalized_reason,
            "evidence_source": normalized_source,
            "evidence_reference": normalized_reference,
        }, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        previous_review = session.query(OrganizationVerificationReview).filter_by(
            tenant_id=case.tenant_id,
            case_id=case.id,
            idempotency_key=idempotency_key,
        ).first()
        if previous_review is not None:
            if previous_review.request_hash != request_hash:
                raise ValueError("Idempotency-Key was already used with different review data.")
            return case

    prior_status = case.status
    if decision == "request_changes":
        target_status = "review_required"
    elif decision == "approve":
        target_status = "verified"
    else:
        target_status = "rejected"

    if target_status in {"verified", "rejected"} and case.status in {
        "pending",
        "verification_unavailable",
        "expired",
    }:
        validate_case_transition(case.status, "in_progress")
        case.status = "in_progress"
    validate_case_transition(case.status, target_status)

    review_id = f"orgvr_{uuid.uuid4().hex}"
    session.add(OrganizationVerificationReview(
        id=review_id,
        tenant_id=case.tenant_id,
        case_id=case.id,
        reviewer_user_id=reviewer_user_id,
        decision=decision,
        reason=normalized_reason,
        evidence_source=normalized_source or None,
        evidence_reference=normalized_reference or None,
        idempotency_key=idempotency_key,
        request_hash=request_hash if idempotency_key is not None else None,
        prior_status=prior_status,
        resulting_status=target_status,
    ))

    if decision == "approve":
        checks = get_case_checks(session, case)
        for check in checks:
            if check.required:
                check.status = "passed"
                check.provider = "manual_review"
                check.reason_code = "reviewer_approved"
                check.evidence_reference = f"review:{review_id}"
                check.evidence_hash = hashlib.sha256(
                    f"{normalized_source}:{normalized_reference}".encode("utf-8")
                ).hexdigest()
                check.authoritative = False
                check.failure_confirmed = False
                check.checked_at = datetime.now(timezone.utc)
        case.completed_at = datetime.now(timezone.utc)
    elif decision == "reject":
        case.completed_at = datetime.now(timezone.utc)

    case.status = target_status
    case.updated_at = datetime.now(timezone.utc)
    return case
