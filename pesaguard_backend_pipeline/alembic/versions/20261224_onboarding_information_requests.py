"""Persist structured information requests and applicant responses."""

from alembic import op
import sqlalchemy as sa


revision = "20261224_onboarding_information_requests"
down_revision = "20261223_assisted_engagement"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "onboarding_information_requests",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("organization_id", sa.String(length=128), nullable=False),
        sa.Column("submission_id", sa.String(length=64), nullable=False),
        sa.Column("decision_id", sa.String(length=64), nullable=False),
        sa.Column("requested_by_user_id", sa.String(length=128), nullable=False),
        sa.Column("section", sa.String(length=32), nullable=False),
        sa.Column("responsible_party", sa.String(length=16), server_default="applicant", nullable=False),
        sa.Column("encrypted_request", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=16), server_default="open", nullable=False),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("encrypted_response", sa.Text(), nullable=True),
        sa.Column("responded_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("resolved_by_user_id", sa.String(length=128), nullable=True),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "section IN ('business_information', 'organization_details', 'ownership_contacts', "
            "'documents', 'mpesa', 'security_access', 'review')",
            name="ck_onboarding_information_request_section",
        ),
        sa.CheckConstraint(
            "responsible_party IN ('applicant', 'representative', 'business')",
            name="ck_onboarding_information_request_responsible_party",
        ),
        sa.CheckConstraint(
            "status IN ('open', 'responded', 'resolved', 'cancelled')",
            name="ck_onboarding_information_request_status",
        ),
        sa.ForeignKeyConstraint(
            ["submission_id", "tenant_id", "organization_id"],
            [
                "onboarding_submissions.id",
                "onboarding_submissions.tenant_id",
                "onboarding_submissions.organization_id",
            ],
            ondelete="CASCADE",
            name="fk_onboarding_information_request_submission_scope",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_onboarding_information_request_submission_status",
        "onboarding_information_requests",
        ["tenant_id", "submission_id", "status", "requested_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_onboarding_information_request_submission_status",
        table_name="onboarding_information_requests",
    )
    op.drop_table("onboarding_information_requests")
