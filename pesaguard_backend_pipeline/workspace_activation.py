"""Shared DB-only canonical workspace activation policy."""

def workspace_has_staff_approval(session, organization, submission) -> bool:
    """Check the latest canonical review, not editable legacy activation metadata."""
    if organization is None or submission is None:
        return False
    owner_id = str(organization.owner_user_id or "").strip()
    if (
        not owner_id
        or submission.requested_by_user_id != owner_id
        or submission.tenant_id != organization.tenant_id
        or submission.organization_id != organization.id
        or submission.organization_verification_status not in {"VERIFIED", "NOT_REQUIRED"}
    ):
        return False
    try:
        from pesaguard_backend_pipeline.models import OnboardingApplicationDecision
    except ImportError:
        from models import OnboardingApplicationDecision
    latest_review = session.query(OnboardingApplicationDecision).filter_by(
        tenant_id=organization.tenant_id,
        organization_id=organization.id,
        submission_id=submission.id,
    ).order_by(
        OnboardingApplicationDecision.decided_at.desc(), OnboardingApplicationDecision.id.desc(),
    ).first()
    if latest_review is None or latest_review.decision != "approve":
        return False
    reviewer = str(latest_review.reviewer_id or "").strip()
    return bool(reviewer and reviewer != owner_id)


def workspace_has_confirmed_activation(session, organization) -> bool:
    """Require staff review and persisted activation for every workspace role."""
    if organization is None or str(organization.status or "").strip().lower() != "active":
        return False
    try:
        from pesaguard_backend_pipeline.models import OnboardingSubmission
    except ImportError:
        from models import OnboardingSubmission
    submission = session.query(OnboardingSubmission).filter_by(
        tenant_id=organization.tenant_id, organization_id=organization.id,
    ).order_by(OnboardingSubmission.created_at.desc(), OnboardingSubmission.id.desc()).first()
    return (
        submission is not None
        and submission.application_status == "ACTIVE"
        and submission.provisioning_status == "ACTIVE"
        and workspace_has_staff_approval(session, organization, submission)
    )


def confirmed_workspace_clause():
    """SQL predicate for batching invitations without scanning stale workspaces."""
    from sqlalchemy import and_, func, select
    from sqlalchemy.orm import aliased

    from pesaguard_backend_pipeline.models import (
        OnboardingApplicationDecision, OnboardingSubmission, Organization,
    )

    candidate = aliased(OnboardingSubmission)
    decision = aliased(OnboardingApplicationDecision)
    latest_app = (
        select(OnboardingSubmission.id)
        .where(OnboardingSubmission.tenant_id == Organization.tenant_id,
               OnboardingSubmission.organization_id == Organization.id)
        .order_by(OnboardingSubmission.created_at.desc(), OnboardingSubmission.id.desc())
        .limit(1).correlate(Organization).scalar_subquery()
    )
    latest_decision = (
        select(OnboardingApplicationDecision.id)
        .where(OnboardingApplicationDecision.tenant_id == candidate.tenant_id,
               OnboardingApplicationDecision.organization_id == candidate.organization_id,
               OnboardingApplicationDecision.submission_id == candidate.id)
        .order_by(OnboardingApplicationDecision.decided_at.desc(), OnboardingApplicationDecision.id.desc())
        .limit(1).correlate(candidate).scalar_subquery()
    )
    return and_(
        Organization.status == "active",
        select(candidate.id)
        .join(decision, decision.id == latest_decision)
        .where(candidate.id == latest_app,
               candidate.requested_by_user_id == Organization.owner_user_id,
               candidate.application_status == "ACTIVE",
               candidate.provisioning_status == "ACTIVE",
               candidate.organization_verification_status.in_(("VERIFIED", "NOT_REQUIRED")),
               decision.decision == "approve",
               func.trim(decision.reviewer_id) != "",
               func.trim(decision.reviewer_id) != func.trim(Organization.owner_user_id))
        .correlate(Organization).exists(),
    )
