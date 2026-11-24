"""Add application decisions, reapplications, appeals, and tenant lifecycle events."""

from alembic import op
import sqlalchemy as sa


revision = "20261122_post_onboarding_lifecycle"
down_revision = "20261221_onboarding_provisioning_steps"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("onboarding_submissions") as batch:
        batch.drop_constraint("uq_onboarding_submission_org", type_="unique")
    op.create_index(
        "ix_onboarding_submission_tenant_org_created",
        "onboarding_submissions",
        ["tenant_id", "organization_id", "created_at"],
    )
    op.create_table(
        "onboarding_application_decisions",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("organization_id", sa.String(length=128), nullable=False),
        sa.Column("submission_id", sa.String(length=64), nullable=False),
        sa.Column("decision", sa.String(length=32), nullable=False),
        sa.Column("category", sa.String(length=32), nullable=False, server_default="not_specified"),
        sa.Column("customer_reason", sa.Text(), nullable=False),
        sa.Column("internal_reason", sa.Text(), nullable=True),
        sa.Column("reviewer_id", sa.String(length=128), nullable=False),
        sa.Column("reapplication_allowed", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("appeal_allowed", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("appeal_deadline", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "decision IN ('approve', 'reject', 'request_information', 'start_review')",
            name="ck_onboarding_application_decision_type",
        ),
        sa.CheckConstraint(
            "category IN ('not_specified', 'invalid_organization', 'incomplete_documentation', "
            "'failed_verification', 'unauthorized_representative', 'duplicate_application', "
            "'security_compliance', 'eligibility', 'other')",
            name="ck_onboarding_application_decision_category",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_onboarding_application_decision_submission",
        "onboarding_application_decisions",
        ["tenant_id", "submission_id", "decided_at"],
    )

    op.create_table(
        "onboarding_reapplications",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("organization_id", sa.String(length=128), nullable=False),
        sa.Column("previous_submission_id", sa.String(length=64), nullable=False),
        sa.Column("new_submission_id", sa.String(length=64), nullable=False),
        sa.Column("requested_by_user_id", sa.String(length=128), nullable=False),
        sa.Column("policy_snapshot", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "tenant_id",
            "previous_submission_id",
            "new_submission_id",
            name="uq_onboarding_reapplication_pair",
        ),
        sa.CheckConstraint("length(trim(policy_snapshot)) > 0", name="ck_onboarding_reapplication_policy"),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "onboarding_appeals",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("organization_id", sa.String(length=128), nullable=False),
        sa.Column("original_submission_id", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="SUBMITTED"),
        sa.Column("explanation", sa.Text(), nullable=False),
        sa.Column("evidence", sa.JSON(), nullable=False, server_default="[]"),
        sa.Column("submitted_by_user_id", sa.String(length=128), nullable=False),
        sa.Column("submitted_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("assigned_reviewer_id", sa.String(length=128), nullable=True),
        sa.Column("decision_reason", sa.Text(), nullable=True),
        sa.Column("decided_by_user_id", sa.String(length=128), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("tenant_id", "original_submission_id", name="uq_onboarding_original_appeal"),
        sa.CheckConstraint(
            "status IN ('AVAILABLE', 'SUBMITTED', 'UNDER_REVIEW', 'UPHELD', 'OVERTURNED', 'CLOSED')",
            name="ck_onboarding_appeal_status",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_onboarding_appeal_tenant_status",
        "onboarding_appeals",
        ["tenant_id", "status", "submitted_at"],
    )

    op.create_table(
        "tenant_lifecycle_events",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("organization_id", sa.String(length=128), nullable=True),
        sa.Column("submission_id", sa.String(length=64), nullable=True),
        sa.Column("event_type", sa.String(length=24), nullable=False),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("actor_user_id", sa.String(length=128), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "event_type IN ('approved', 'activated', 'rejected', 'suspended', 'deactivated', 'terminated', 'reactivated')",
            name="ck_tenant_lifecycle_event_type",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_tenant_lifecycle_event_tenant_created",
        "tenant_lifecycle_events",
        ["tenant_id", "created_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_tenant_lifecycle_event_tenant_created", table_name="tenant_lifecycle_events")
    op.drop_table("tenant_lifecycle_events")
    op.drop_index("ix_onboarding_appeal_tenant_status", table_name="onboarding_appeals")
    op.drop_table("onboarding_appeals")
    op.drop_table("onboarding_reapplications")
    op.drop_index("ix_onboarding_application_decision_submission", table_name="onboarding_application_decisions")
    op.drop_table("onboarding_application_decisions")
    op.drop_index(
        "ix_onboarding_submission_tenant_org_created",
        table_name="onboarding_submissions",
    )
    with op.batch_alter_table("onboarding_submissions") as batch:
        batch.create_unique_constraint(
            "uq_onboarding_submission_org",
            ["tenant_id", "organization_id"],
        )
