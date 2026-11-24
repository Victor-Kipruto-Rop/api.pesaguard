"""Link onboarding evidence to assisted cases."""

import sqlalchemy as sa
from alembic import op


revision = "20261220_assisted_case_evidence"
down_revision = "20261219_evidence_review"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_index("uq_onboarding_evidence_current", table_name="onboarding_evidence_documents")
    with op.batch_alter_table("onboarding_evidence_documents") as batch:
        batch.drop_constraint(
            "uq_onboarding_evidence_user_document_version",
            type_="unique",
        )
        batch.add_column(sa.Column("assisted_case_id", sa.String(length=64), nullable=True))
        batch.create_foreign_key(
            "fk_onboarding_evidence_assisted_case",
            "assisted_onboarding_cases",
            ["assisted_case_id"],
            ["id"],
        )
    op.create_index(
        "uq_onboarding_evidence_user_document_version",
        "onboarding_evidence_documents",
        ["tenant_id", "user_id", "document_type", "version"],
        unique=True,
        postgresql_where=sa.text("assisted_case_id IS NULL"),
        sqlite_where=sa.text("assisted_case_id IS NULL"),
    )
    op.create_index(
        "uq_onboarding_evidence_case_document_version",
        "onboarding_evidence_documents",
        ["tenant_id", "assisted_case_id", "document_type", "version"],
        unique=True,
        postgresql_where=sa.text("assisted_case_id IS NOT NULL"),
        sqlite_where=sa.text("assisted_case_id IS NOT NULL"),
    )
    op.create_index(
        "uq_onboarding_evidence_current",
        "onboarding_evidence_documents",
        ["tenant_id", "user_id", "document_type"],
        unique=True,
        postgresql_where=sa.text("assisted_case_id IS NULL AND is_current = true"),
        sqlite_where=sa.text("assisted_case_id IS NULL AND is_current = 1"),
    )
    op.create_index(
        "uq_onboarding_evidence_case_current",
        "onboarding_evidence_documents",
        ["tenant_id", "assisted_case_id", "document_type"],
        unique=True,
        postgresql_where=sa.text("assisted_case_id IS NOT NULL AND is_current = true"),
        sqlite_where=sa.text("assisted_case_id IS NOT NULL AND is_current = 1"),
    )
    op.create_index(
        "ix_onboarding_evidence_case_uploaded",
        "onboarding_evidence_documents",
        ["tenant_id", "assisted_case_id", "uploaded_at"],
    )


def downgrade() -> None:
    for index_name in (
        "ix_onboarding_evidence_case_uploaded",
        "uq_onboarding_evidence_case_current",
        "uq_onboarding_evidence_current",
        "uq_onboarding_evidence_case_document_version",
        "uq_onboarding_evidence_user_document_version",
    ):
        op.drop_index(index_name, table_name="onboarding_evidence_documents")
    with op.batch_alter_table("onboarding_evidence_documents") as batch:
        batch.drop_constraint("fk_onboarding_evidence_assisted_case", type_="foreignkey")
        batch.drop_column("assisted_case_id")
        batch.create_unique_constraint(
            "uq_onboarding_evidence_user_document_version",
            ["tenant_id", "user_id", "document_type", "version"],
        )
    op.create_index(
        "uq_onboarding_evidence_current",
        "onboarding_evidence_documents",
        ["tenant_id", "user_id", "document_type"],
        unique=True,
        postgresql_where=sa.text("is_current = true"),
        sqlite_where=sa.text("is_current = 1"),
    )
