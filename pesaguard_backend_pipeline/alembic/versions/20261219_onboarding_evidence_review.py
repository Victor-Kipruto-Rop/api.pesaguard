"""Add immutable evidence versions and per-document verification state."""

import sqlalchemy as sa
from alembic import op


revision = "20261219_evidence_review"
down_revision = "20261218_submission_revisions"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("onboarding_evidence_documents") as batch:
        batch.drop_constraint(
            "uq_onboarding_evidence_user_document_type",
            type_="unique",
        )
        batch.add_column(sa.Column("version", sa.Integer(), nullable=False, server_default="1"))
        batch.add_column(sa.Column("is_current", sa.Boolean(), nullable=False, server_default=sa.true()))
        batch.add_column(sa.Column(
            "verification_status",
            sa.String(length=24),
            nullable=False,
            server_default="UPLOADED",
        ))
        batch.add_column(sa.Column("reviewed_by_user_id", sa.String(length=128), nullable=True))
        batch.add_column(sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("review_idempotency_key", sa.String(length=64), nullable=True))
        batch.add_column(sa.Column("rejection_reason", sa.String(length=1000), nullable=True))
        batch.add_column(sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True))
        batch.create_unique_constraint(
            "uq_onboarding_evidence_user_document_version",
            ["tenant_id", "user_id", "document_type", "version"],
        )
        batch.create_check_constraint(
            "ck_onboarding_evidence_verification_status",
            "verification_status IN ('UPLOADED', 'UNDER_REVIEW', 'VERIFIED', "
            "'REJECTED', 'REUPLOAD_REQUIRED', 'EXPIRED')",
        )
        batch.create_check_constraint("ck_onboarding_evidence_version", "version > 0")
    op.create_index(
        "uq_onboarding_evidence_current",
        "onboarding_evidence_documents",
        ["tenant_id", "user_id", "document_type"],
        unique=True,
        postgresql_where=sa.text("is_current = true"),
        sqlite_where=sa.text("is_current = 1"),
    )


def downgrade() -> None:
    op.drop_index(
        "uq_onboarding_evidence_current",
        table_name="onboarding_evidence_documents",
    )
    with op.batch_alter_table("onboarding_evidence_documents") as batch:
        batch.drop_constraint("ck_onboarding_evidence_version", type_="check")
        batch.drop_constraint("ck_onboarding_evidence_verification_status", type_="check")
        batch.drop_constraint(
            "uq_onboarding_evidence_user_document_version",
            type_="unique",
        )
        batch.drop_column("expires_at")
        batch.drop_column("rejection_reason")
        batch.drop_column("review_idempotency_key")
        batch.drop_column("reviewed_at")
        batch.drop_column("reviewed_by_user_id")
        batch.drop_column("verification_status")
        batch.drop_column("is_current")
        batch.drop_column("version")
        batch.create_unique_constraint(
            "uq_onboarding_evidence_user_document_type",
            ["tenant_id", "user_id", "document_type"],
        )
