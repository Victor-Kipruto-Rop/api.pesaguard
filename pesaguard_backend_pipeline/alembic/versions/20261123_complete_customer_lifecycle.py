"""Restore self-service and assisted methods and add further-verification lifecycle records."""

from alembic import op
import sqlalchemy as sa


revision = "20261123_complete_customer_lifecycle"
down_revision = "20261122_post_onboarding_lifecycle"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("organizations") as batch:
        batch.drop_constraint("ck_organizations_onboarding_method", type_="check")
        batch.create_check_constraint(
            "ck_organizations_onboarding_method",
            "onboarding_method IN ('SELF_SERVICE', 'ASSISTED')",
        )
    with op.batch_alter_table("onboarding_submissions") as batch:
        batch.drop_constraint("ck_onboarding_submission_method", type_="check")
        batch.create_check_constraint(
            "ck_onboarding_submission_method",
            "onboarding_method IN ('SELF_SERVICE', 'ASSISTED')",
        )

    with op.batch_alter_table("onboarding_application_decisions") as batch:
        batch.drop_constraint("ck_onboarding_application_decision_type", type_="check")
        batch.create_check_constraint(
            "ck_onboarding_application_decision_type",
            "decision IN ('approve', 'reject', 'request_information', "
            "'request_verification', 'start_review')",
        )

    with op.batch_alter_table("organization_invitations") as batch:
        batch.add_column(sa.Column(
            "purpose",
            sa.String(length=64),
            nullable=False,
            server_default="ASSISTED_ONBOARDING_ADMIN",
        ))
        batch.add_column(sa.Column(
            "intended_administrator_name",
            sa.String(length=160),
            nullable=True,
        ))
        batch.add_column(sa.Column(
            "last_sent_at",
            sa.DateTime(timezone=True),
            nullable=True,
        ))
        batch.add_column(sa.Column(
            "resend_count",
            sa.Integer(),
            nullable=False,
            server_default="0",
        ))
        batch.create_check_constraint(
            "ck_org_invitations_purpose",
            "purpose IN ('ASSISTED_ONBOARDING_ADMIN', 'TEAM_MEMBER')",
        )
        batch.create_check_constraint(
            "ck_org_invitations_resend_count",
            "resend_count >= 0",
        )

    op.create_table(
        "onboarding_verification_requests",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("organization_id", sa.String(length=128), nullable=False),
        sa.Column("submission_id", sa.String(length=64), nullable=False),
        sa.Column("decision_id", sa.String(length=64), nullable=False),
        sa.Column("requester_user_id", sa.String(length=128), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="REQUESTED"),
        sa.Column("requirements", sa.JSON(), nullable=False, server_default="[]"),
        sa.Column("customer_message", sa.Text(), nullable=False),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("submitted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reviewer_user_id", sa.String(length=128), nullable=True),
        sa.CheckConstraint(
            "status IN ('REQUESTED', 'SUBMITTED', 'UNDER_REVIEW', 'SATISFIED', 'REJECTED')",
            name="ck_onboarding_verification_request_status",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "tenant_id",
            "submission_id",
            "decision_id",
            name="uq_onboarding_verification_request",
        ),
    )
    op.create_index(
        "ix_onboarding_verification_request_tenant_status",
        "onboarding_verification_requests",
        ["tenant_id", "status", "requested_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_onboarding_verification_request_tenant_status",
        table_name="onboarding_verification_requests",
    )
    op.drop_table("onboarding_verification_requests")

    with op.batch_alter_table("organization_invitations") as batch:
        batch.drop_constraint("ck_org_invitations_resend_count", type_="check")
        batch.drop_constraint("ck_org_invitations_purpose", type_="check")
        batch.drop_column("resend_count")
        batch.drop_column("last_sent_at")
        batch.drop_column("intended_administrator_name")
        batch.drop_column("purpose")

    with op.batch_alter_table("onboarding_application_decisions") as batch:
        batch.drop_constraint("ck_onboarding_application_decision_type", type_="check")
        batch.create_check_constraint(
            "ck_onboarding_application_decision_type",
            "decision IN ('approve', 'reject', 'request_information', 'start_review')",
        )
    with op.batch_alter_table("onboarding_submissions") as batch:
        batch.drop_constraint("ck_onboarding_submission_method", type_="check")
        batch.create_check_constraint(
            "ck_onboarding_submission_method",
            "onboarding_method IN ('SELF_SERVICE', 'ASSISTED')",
        )
    with op.batch_alter_table("organizations") as batch:
        batch.drop_constraint("ck_organizations_onboarding_method", type_="check")
        batch.create_check_constraint(
            "ck_organizations_onboarding_method",
            "onboarding_method IN ('SELF_SERVICE', 'ASSISTED')",
        )
