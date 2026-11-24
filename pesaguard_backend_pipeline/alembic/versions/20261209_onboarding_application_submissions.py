"""Persist onboarding application submissions and agreement acceptance."""

from alembic import op
import sqlalchemy as sa


revision = "20261209_onboarding_application_submissions"
down_revision = "20261208_expand_audit_outbox_id"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "onboarding_submissions",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("organization_id", sa.String(length=128), nullable=False),
        sa.Column("requested_by_user_id", sa.String(length=128), nullable=False),
        sa.Column("application_reference", sa.String(length=40), nullable=False),
        sa.Column("activation_workflow_id", sa.String(length=64), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("queue_job_id", sa.String(length=80), nullable=True),
        sa.Column("status", sa.String(length=24), server_default="queued", nullable=False),
        sa.Column("submitted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["organization_id", "tenant_id"],
            ["organizations.id", "organizations.tenant_id"],
            name="fk_onboarding_submission_organization_scope",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "application_reference",
            name="uq_onboarding_submission_reference",
        ),
        sa.UniqueConstraint(
            "id", "tenant_id", "organization_id",
            name="uq_onboarding_submission_scope",
        ),
        sa.UniqueConstraint(
            "tenant_id", "organization_id",
            name="uq_onboarding_submission_org",
        ),
        sa.CheckConstraint(
            "status IN ('queued', 'submitted', 'queue_failed', 'needs_information', 'approved', 'rejected')",
            name="ck_onboarding_submission_status",
        ),
        sa.CheckConstraint(
            "length(trim(application_reference)) > 0",
            name="ck_onboarding_submission_reference_nonempty",
        ),
    )
    op.create_index(
        "ix_onboarding_submission_tenant_status",
        "onboarding_submissions",
        ["tenant_id", "status", "created_at"],
    )

    op.create_table(
        "onboarding_agreement_acceptances",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("organization_id", sa.String(length=128), nullable=False),
        sa.Column("submission_id", sa.String(length=64), nullable=False),
        sa.Column("agreement_id", sa.String(length=64), nullable=False),
        sa.Column("title", sa.String(length=160), nullable=False),
        sa.Column("version", sa.String(length=80), nullable=False),
        sa.Column("document_url", sa.String(length=2048), nullable=False),
        sa.Column("accepted_by_user_id", sa.String(length=128), nullable=False),
        sa.Column("accepted_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["submission_id", "tenant_id", "organization_id"],
            [
                "onboarding_submissions.id",
                "onboarding_submissions.tenant_id",
                "onboarding_submissions.organization_id",
            ],
            name="fk_onboarding_agreement_submission_scope",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "submission_id", "agreement_id", "version",
            name="uq_onboarding_agreement_acceptance",
        ),
        sa.CheckConstraint(
            "length(trim(agreement_id)) > 0 AND length(trim(version)) > 0",
            name="ck_onboarding_agreement_identity_nonempty",
        ),
    )
    op.create_index(
        "ix_onboarding_agreement_org_accepted",
        "onboarding_agreement_acceptances",
        ["tenant_id", "organization_id", "accepted_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_onboarding_agreement_org_accepted",
        table_name="onboarding_agreement_acceptances",
    )
    op.drop_table("onboarding_agreement_acceptances")
    op.drop_index(
        "ix_onboarding_submission_tenant_status",
        table_name="onboarding_submissions",
    )
    op.drop_table("onboarding_submissions")
