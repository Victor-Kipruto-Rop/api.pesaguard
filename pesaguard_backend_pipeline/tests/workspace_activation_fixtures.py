"""Test-only fixtures for durable, canonical workspace approval facts."""

from datetime import UTC, datetime
from uuid import uuid4

from models import OnboardingApplicationDecision, OnboardingSubmission, OrganizationApproval, UserAccount


def seed_staff_reviewer(session, *, reviewer_id=None, tenant_id=None):
    key = uuid4().hex[:14]
    reviewer_id = reviewer_id or f"staff-{key}"
    tenant_id = tenant_id or f"platform-{key}"
    session.add(UserAccount(
        id=reviewer_id, tenant_id=tenant_id, username=reviewer_id,
        email=f"{reviewer_id}@example.test", status="active", roles=["platform-admin"],
        attributes={"email_verified": True, "onboarding_completed": True},
    ))
    return reviewer_id, tenant_id


def record_approval(session, submission, *, reviewer_id=None, decision="approve", decided_at=None):
    if reviewer_id is None:
        reviewer_id, _ = seed_staff_reviewer(session)
    now = decided_at or datetime.now(UTC)
    row = OnboardingApplicationDecision(
        id=f"decision-{uuid4().hex[:20]}",
        tenant_id=submission.tenant_id,
        organization_id=submission.organization_id,
        submission_id=submission.id,
        decision=decision,
        category="not_specified",
        customer_reason="Synthetic review decision.",
        reviewer_id=reviewer_id,
        decided_at=now,
    )
    session.add(row)
    workflow = session.get(OrganizationApproval, submission.activation_workflow_id)
    if workflow is not None:
        workflow.status = "approved" if decision == "approve" else "rejected"
        workflow.approver_id = reviewer_id
        workflow.reviewed_at = now
    return row


def seed_application(
    session, tenant, organization, owner, *, status="SUBMITTED", verification="VERIFIED",
    provisioning="NOT_STARTED", approved=False, created_at=None,
):
    key = uuid4().hex[:18]
    now = created_at or datetime.now(UTC)
    workflow = OrganizationApproval(
        id=f"workflow-{key}", tenant_id=tenant, organization_id=organization,
        request_type="onboarding_submission", requested_by=owner, status="pending", created_at=now,
    )
    session.add(workflow)
    application = OnboardingSubmission(
        id=f"submission-{key}", tenant_id=tenant, organization_id=organization,
        requested_by_user_id=owner, application_reference=f"PG-{now:%Y%m%d}-{key[:12].upper()}",
        onboarding_method="SELF_SERVICE", application_status=status, current_step="review",
        organization_verification_status=verification, provisioning_status=provisioning,
        activation_workflow_id=workflow.id, submitted_at=now, created_at=now, updated_at=now,
        idempotency_key=f"submission-key-{key}",
        status="approved" if status in {"ACTIVE", "APPROVED"} else "submitted",
    )
    session.add(application)
    if approved:
        record_approval(session, application)
    return application


def seed_provisioned_application(session, tenant, organization, owner):
    return seed_application(
        session, tenant, organization, owner, status="ACTIVE", provisioning="ACTIVE", approved=True,
    )
