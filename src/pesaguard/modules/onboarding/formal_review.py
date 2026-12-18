"""Shared database predicates for formal onboarding review.

A canonical SUBMITTED status is not proof of submission: the writer may set it
while the newest revision is still queuing. Require its durable acceptance.
"""
from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import aliased

from pesaguard_backend_pipeline.models import OnboardingSubmission, OnboardingSubmissionRevision


FORMAL_APPLICATION_STATUSES = (
    "SUBMITTED", "UNDER_REVIEW", "ACTION_REQUIRED", "APPROVED", "PROVISIONING",
    "PROVISIONING_FAILED", "ACTIVE", "REJECTED", "EXPIRED", "WITHDRAWN",
)


def formal_review_eligible(submission=OnboardingSubmission):
    revision = aliased(OnboardingSubmissionRevision)
    latest = (
        select(revision.id)
        .where(
            revision.tenant_id == submission.tenant_id,
            revision.organization_id == submission.organization_id,
            revision.submission_id == submission.id,
        )
        .order_by(revision.revision_number.desc(), revision.id.desc())
        .limit(1)
        .correlate(submission)
        .scalar_subquery()
    )
    accepted = (
        select(revision.id)
        .where(
            revision.id == latest,
            revision.status == "SUBMITTED",
            revision.queued_at.is_not(None),
        )
        .correlate(submission)
        .exists()
    )
    return and_(
        submission.application_status.in_(FORMAL_APPLICATION_STATUSES),
        func.lower(submission.status) != "queue_failed",
        or_(
            accepted,
            # Historical rows before revisions were introduced already have a
            # recorded submission timestamp. Never fall back past a newer revision.
            and_(latest.is_(None), submission.submitted_at.is_not(None)),
        ),
    )


def organization_has_current_formal_application(tenant_id, organization_id):
    """For the formal document queue, never use an old application to review a new draft."""
    candidate = aliased(OnboardingSubmission)
    newer = aliased(OnboardingSubmission)
    has_newer = (
        select(newer.id)
        .where(
            newer.tenant_id == candidate.tenant_id,
            newer.organization_id == candidate.organization_id,
            newer.application_status != "EXPIRED",
            or_(
                newer.created_at > candidate.created_at,
                and_(newer.created_at == candidate.created_at, newer.id > candidate.id),
            ),
        )
        .correlate(candidate)
        .exists()
    )
    return (
        select(candidate.id)
        .where(
            candidate.tenant_id == tenant_id,
            candidate.organization_id == organization_id,
            candidate.application_status.notin_(("WITHDRAWN", "REJECTED", "EXPIRED")),
            formal_review_eligible(candidate),
            ~has_newer,
        )
        .exists()
    )


# The applicant and the reviewer use the same acceptance boundary. Legacy
# projects may have a canonical SUBMITTED value before their RQ acknowledgement.
def pending_applicant_submission_delivery(session, submission):
    """Return the unresolved delivery phase for an apparently submitted row."""
    if submission is None or submission.application_status != "SUBMITTED":
        return None
    if str(submission.status or "").lower() == "queue_failed":
        return "QUEUE_FAILED"
    latest_status = (
        select(OnboardingSubmissionRevision.status)
        .where(
            OnboardingSubmissionRevision.submission_id == submission.id,
            OnboardingSubmissionRevision.tenant_id == submission.tenant_id,
            OnboardingSubmissionRevision.organization_id == submission.organization_id,
        )
        .order_by(OnboardingSubmissionRevision.revision_number.desc(), OnboardingSubmissionRevision.id.desc())
        .limit(1)
        .scalar_subquery()
    )
    accepted, revision_status = session.execute(
        select(formal_review_eligible(), latest_status).where(
            OnboardingSubmission.id == submission.id,
            OnboardingSubmission.tenant_id == submission.tenant_id,
            OnboardingSubmission.organization_id == submission.organization_id,
        )
    ).one()
    if accepted:
        return None
    return "QUEUE_FAILED" if revision_status == "QUEUE_FAILED" else "QUEUING"


def applicant_status_during_delivery(submission, delivery, *, previously_completed=False):
    """Keep corrections in the correction flow and first submissions on Review."""
    if delivery is None:
        return None
    metadata = submission.metadata_json if isinstance(submission.metadata_json, dict) else {}
    if previously_completed or metadata.get("queue_failure_from_action_required") is True:
        return "ACTION_REQUIRED"
    return "DRAFT"


def applicant_delivery_explanation(delivery):
    if delivery == "QUEUE_FAILED":
        return "Your application is saved, but was not sent for review. Return to Review & Submission to retry."
    if delivery == "QUEUING":
        return "Your application is saved. We are confirming delivery to the review queue; review has not started."
    return None
