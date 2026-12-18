"""Applicant projection agrees with the durable admin review boundary."""
from datetime import datetime, timezone

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from pesaguard.modules.onboarding.formal_review import (
    applicant_delivery_explanation,
    applicant_status_during_delivery,
    pending_applicant_submission_delivery,
)
from pesaguard_backend_pipeline.models import OnboardingSubmission, OnboardingSubmissionRevision


def test_applicant_sees_saved_draft_until_latest_revision_is_accepted():
    engine = create_engine("sqlite://")
    OnboardingSubmission.__table__.create(engine)
    OnboardingSubmissionRevision.__table__.create(engine)
    now = datetime(2026, 12, 17, tzinfo=timezone.utc)

    with Session(engine) as session:
        app = OnboardingSubmission(
            id="app", tenant_id="tenant", organization_id="org",
            requested_by_user_id="owner", activation_workflow_id="workflow",
            application_reference="PG-APP", idempotency_key="app",
            application_status="SUBMITTED", status="queued",
            # The legacy worker may have written this before acknowledgement.
            submitted_at=now,
        )
        rev = OnboardingSubmissionRevision(
            id="first", submission_id=app.id, tenant_id=app.tenant_id,
            organization_id=app.organization_id, revision_number=1,
            submitted_by_user_id="owner", idempotency_key="attempt-1",
            status="QUEUING", encrypted_snapshot="fixture",
        )
        session.add_all([app, rev])
        assert pending_applicant_submission_delivery(session, app) == "QUEUING"
        assert applicant_status_during_delivery(app, "QUEUING") == "DRAFT"
        assert "review has not started" in applicant_delivery_explanation("QUEUING")

        rev.status = "QUEUE_FAILED"
        assert pending_applicant_submission_delivery(session, app) == "QUEUE_FAILED"
        assert applicant_status_during_delivery(app, "QUEUE_FAILED") == "DRAFT"
        assert "was not sent for review" in applicant_delivery_explanation("QUEUE_FAILED")

        rev.status = "SUBMITTED"
        assert pending_applicant_submission_delivery(session, app) == "QUEUING"
        rev.queued_at = now
        assert pending_applicant_submission_delivery(session, app) is None

        replacement = OnboardingSubmissionRevision(
            id="second", submission_id=app.id, tenant_id=app.tenant_id,
            organization_id=app.organization_id, revision_number=2,
            submitted_by_user_id="owner", idempotency_key="attempt-2",
            status="QUEUING", encrypted_snapshot="fixture",
        )
        session.add(replacement)
        assert pending_applicant_submission_delivery(session, app) == "QUEUING"
        assert applicant_status_during_delivery(app, "QUEUING", previously_completed=True) == "ACTION_REQUIRED"

        app.status = "queue_failed"
        app.metadata_json = {"queue_failure_from_action_required": True}
        assert pending_applicant_submission_delivery(session, app) == "QUEUE_FAILED"
        assert applicant_status_during_delivery(app, "QUEUE_FAILED") == "ACTION_REQUIRED"

        app.application_status = "WITHDRAWN"
        assert pending_applicant_submission_delivery(session, app) is None
        assert applicant_status_during_delivery(app, None) is None


def test_legacy_accepted_application_keeps_status():
    engine = create_engine("sqlite://")
    OnboardingSubmission.__table__.create(engine)
    OnboardingSubmissionRevision.__table__.create(engine)
    with Session(engine) as session:
        app = OnboardingSubmission(
            id="legacy", tenant_id="tenant", organization_id="org",
            requested_by_user_id="owner", activation_workflow_id="workflow",
            application_reference="PG-LEGACY", idempotency_key="legacy",
            application_status="SUBMITTED", status="submitted",
            submitted_at=datetime(2026, 12, 17, tzinfo=timezone.utc),
        )
        session.add(app)
        assert pending_applicant_submission_delivery(session, app) is None
        assert applicant_status_during_delivery(app, None) is None
