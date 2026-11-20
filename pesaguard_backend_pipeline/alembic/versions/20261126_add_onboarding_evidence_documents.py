"""Persist encrypted organization onboarding evidence."""

from alembic import op
import sqlalchemy as sa


revision = "20261126_add_onboarding_evidence_documents"
down_revision = "20261125_add_otp_last_sent_at"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "onboarding_evidence_documents",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("user_id", sa.String(length=128), nullable=False),
        sa.Column("document_type", sa.String(length=64), nullable=False),
        sa.Column("file_name", sa.String(length=255), nullable=False),
        sa.Column("content_type", sa.String(length=80), nullable=False),
        sa.Column("size_bytes", sa.Integer(), nullable=False),
        sa.Column("content_sha256", sa.String(length=64), nullable=False),
        sa.Column("encrypted_content", sa.Text(), nullable=False),
        sa.Column("storage_status", sa.String(length=16), server_default="stored", nullable=False),
        sa.Column("uploaded_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "document_type IN ('certificate_of_incorporation', 'memorandum_articles', "
            "'beneficial_ownership_disclosure', 'regulatory_license')",
            name="ck_onboarding_evidence_document_type",
        ),
        sa.CheckConstraint(
            "size_bytes > 0 AND size_bytes <= 5242880",
            name="ck_onboarding_evidence_size",
        ),
        sa.CheckConstraint(
            "storage_status IN ('stored', 'failed')",
            name="ck_onboarding_evidence_storage_status",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "tenant_id", "user_id", "document_type",
            name="uq_onboarding_evidence_user_document_type",
        ),
    )
    op.create_index(
        "ix_onboarding_evidence_user_uploaded",
        "onboarding_evidence_documents",
        ["tenant_id", "user_id", "uploaded_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_onboarding_evidence_user_uploaded",
        table_name="onboarding_evidence_documents",
    )
    op.drop_table("onboarding_evidence_documents")
