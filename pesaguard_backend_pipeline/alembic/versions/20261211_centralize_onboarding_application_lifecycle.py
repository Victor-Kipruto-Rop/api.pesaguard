"""Add canonical onboarding method and lifecycle dimensions."""

from alembic import op
import sqlalchemy as sa


revision = "20261211_centralize_onboarding_application_lifecycle"
down_revision = "20261210_session_policy_trust_expiry"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("onboarding_submissions", sa.Column("onboarding_method", sa.String(length=32), nullable=False, server_default="SELF_SERVICE"))
    op.add_column("onboarding_submissions", sa.Column("application_status", sa.String(length=32), nullable=False, server_default="DRAFT"))
    op.add_column("onboarding_submissions", sa.Column("current_step", sa.String(length=32), nullable=False, server_default="welcome"))
    op.add_column("onboarding_submissions", sa.Column("organization_verification_status", sa.String(length=32), nullable=False, server_default="NOT_STARTED"))
    op.add_column("onboarding_submissions", sa.Column("provisioning_status", sa.String(length=32), nullable=False, server_default="NOT_STARTED"))
    op.add_column("onboarding_submissions", sa.Column("integration_status", sa.String(length=32), nullable=False, server_default="NOT_CONFIGURED"))
    op.add_column("onboarding_submissions", sa.Column("assigned_reviewer_id", sa.String(length=128), nullable=True))
    op.add_column("onboarding_submissions", sa.Column("review_status", sa.String(length=32), nullable=False, server_default="pending"))
    op.add_column("onboarding_submissions", sa.Column("customer_status_explanation", sa.Text(), nullable=True))
    op.add_column("onboarding_submissions", sa.Column("referral_id", sa.String(length=128), nullable=True))
    op.add_column("onboarding_submissions", sa.Column("invitation_id", sa.String(length=128), nullable=True))
    op.add_column("onboarding_submissions", sa.Column("assisted_case_id", sa.String(length=128), nullable=True))
    op.add_column("onboarding_submissions", sa.Column("metadata", sa.JSON(), nullable=False, server_default="{}"))

    op.execute("""
        UPDATE onboarding_submissions
        SET application_status = CASE status
            WHEN 'submitted' THEN 'SUBMITTED'
            WHEN 'needs_information' THEN 'ACTION_REQUIRED'
            WHEN 'approved' THEN 'APPROVED'
            WHEN 'rejected' THEN 'REJECTED'
            WHEN 'queue_failed' THEN 'PROVISIONING_FAILED'
            ELSE 'DRAFT'
        END,
        review_status = CASE status
            WHEN 'submitted' THEN 'submitted'
            WHEN 'needs_information' THEN 'action_required'
            WHEN 'approved' THEN 'approved'
            WHEN 'rejected' THEN 'rejected'
            ELSE 'pending'
        END
    """)


def downgrade() -> None:
    for name in (
        "metadata",
        "assisted_case_id",
        "invitation_id",
        "referral_id",
        "customer_status_explanation",
        "review_status",
        "assigned_reviewer_id",
        "integration_status",
        "provisioning_status",
        "organization_verification_status",
        "current_step",
        "application_status",
        "onboarding_method",
    ):
        op.drop_column("onboarding_submissions", name)
