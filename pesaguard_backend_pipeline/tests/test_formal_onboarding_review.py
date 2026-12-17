"""Formal review eligibility against the same SQL predicates used by the routes."""
from datetime import datetime, timedelta, timezone

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from pesaguard.modules.onboarding.formal_review import (
    formal_review_eligible,
    organization_has_current_formal_application,
)
from pesaguard_backend_pipeline.models import OnboardingSubmission, OnboardingSubmissionRevision


def test_review_waits_for_durable_current_submission():
    engine = create_engine("sqlite://")
    OnboardingSubmission.__table__.create(engine)
    OnboardingSubmissionRevision.__table__.create(engine)
    now = datetime(2026, 12, 17, tzinfo=timezone.utc)

    def candidate(identifier, tenant, org, state, *, legacy="queued", submitted_at=None, minutes=0):
        return OnboardingSubmission(
            id=identifier, tenant_id=tenant, organization_id=org,
            requested_by_user_id="fixture", activation_workflow_id="fixture",
            application_reference=f"PG-{identifier}", idempotency_key=identifier,
            application_status=state, status=legacy, submitted_at=submitted_at,
            created_at=now + timedelta(minutes=minutes),
        )

    def revision(app, number, status, queued_at=None):
        return OnboardingSubmissionRevision(
            id=f"{app.id}-{number}", submission_id=app.id,
            tenant_id=app.tenant_id, organization_id=app.organization_id,
            revision_number=number, submitted_by_user_id="fixture",
            idempotency_key=f"attempt-{number}", status=status,
            encrypted_snapshot="fixture", queued_at=queued_at,
        )

    reviewable = select(OnboardingSubmission.id).where(formal_review_eligible())
    with Session(engine) as session:
        accepted = candidate("ACCEPTED", "tenant-a", "shared", "SUBMITTED")
        unfinished = candidate("UNFINISHED", "tenant-b", "shared", "SUBMITTED", submitted_at=now)
        failed = candidate("FAILEDRQ", "tenant-a", "failed-queue", "SUBMITTED", legacy="queue_failed")
        retried = candidate("RETRYING", "tenant-a", "retrying", "SUBMITTED", submitted_at=now)
        historic = candidate("HISTORIC", "tenant-a", "historical", "UNDER_REVIEW", legacy="submitted", submitted_at=now)
        invited = candidate("INVITED", "tenant-a", "invitation", "INVITED", submitted_at=now)
        draft = candidate("NEW-DRAFT", "tenant-a", "shared", "DRAFT", minutes=1)
        session.add_all([accepted, unfinished, failed, retried, historic, invited, draft])
        session.flush()
        session.add_all([
            revision(accepted, 1, "SUBMITTED", now),
            revision(unfinished, 1, "QUEUING"),
            revision(failed, 1, "SUBMITTED", now),
            revision(retried, 1, "SUBMITTED", now),
            revision(retried, 2, "QUEUE_FAILED"),
        ])
        assert set(session.scalars(reviewable)) == {"ACCEPTED", "HISTORIC"}
        assert session.scalar(select(organization_has_current_formal_application("tenant-a", "shared"))) is False
        assert session.scalar(select(organization_has_current_formal_application("tenant-b", "shared"))) is False
        assert session.scalar(select(organization_has_current_formal_application("tenant-a", "historical"))) is True

        draft.application_status = "SUBMITTED"
        session.add(revision(draft, 1, "SUBMITTED", now))
        assert session.scalar(select(organization_has_current_formal_application("tenant-a", "shared"))) is True
