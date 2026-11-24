"""Store encrypted immutable onboarding submission revisions."""

import sqlalchemy as sa
from alembic import op

revision = "20261218_submission_revisions"
down_revision = "20261217_merge_unified_onboarding"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "onboarding_submission_revisions",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("organization_id", sa.String(length=128), nullable=False),
        sa.Column("submission_id", sa.String(length=64), nullable=False),
        sa.Column("revision_number", sa.Integer(), nullable=False),
        sa.Column("submitted_by_user_id", sa.String(length=128), nullable=False),
        sa.Column("idempotency_key", sa.String(length=64), nullable=False),
        sa.Column(
            "status",
            sa.String(length=24),
            server_default="QUEUING",
            nullable=False,
        ),
        sa.Column("encrypted_snapshot", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("queued_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "status IN ('QUEUING', 'SUBMITTED', 'QUEUE_FAILED')",
            name="ck_onboarding_submission_revision_status",
        ),
        sa.CheckConstraint(
            "revision_number > 0 AND length(trim(idempotency_key)) > 0",
            name="ck_onboarding_submission_revision_identity",
        ),
        sa.ForeignKeyConstraint(
            ["submission_id", "tenant_id", "organization_id"],
            [
                "onboarding_submissions.id",
                "onboarding_submissions.tenant_id",
                "onboarding_submissions.organization_id",
            ],
            name="fk_onboarding_revision_submission_scope",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "tenant_id",
            "submission_id",
            "idempotency_key",
            name="uq_onboarding_submission_revision_idempotency",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "submission_id",
            "revision_number",
            name="uq_onboarding_submission_revision_number",
        ),
    )
    op.create_index(
        "ix_onboarding_submission_revisions_org_created",
        "onboarding_submission_revisions",
        ["tenant_id", "organization_id", "created_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_onboarding_submission_revisions_org_created",
        table_name="onboarding_submission_revisions",
    )
    op.drop_table("onboarding_submission_revisions")
