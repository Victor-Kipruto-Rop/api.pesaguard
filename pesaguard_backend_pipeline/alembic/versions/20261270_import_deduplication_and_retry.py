"""Track import outcomes, deduplicate file submissions, and link retries."""

import sqlalchemy as sa
from alembic import op


revision = "20261270_import_deduplication_and_retry"
down_revision = "20261269_transaction_organization_integrity"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("import_jobs") as batch:
        batch.add_column(
            sa.Column("dedupe_key", sa.String(length=64), nullable=True)
        )
        batch.add_column(
            sa.Column(
                "records_duplicates",
                sa.Integer(),
                nullable=False,
                server_default="0",
            )
        )
        batch.add_column(
            sa.Column(
                "records_review_required",
                sa.Integer(),
                nullable=False,
                server_default="0",
            )
        )
        batch.add_column(
            sa.Column(
                "retryable",
                sa.Boolean(),
                nullable=False,
                server_default=sa.false(),
            )
        )
        batch.add_column(
            sa.Column("retry_of_import_id", sa.String(), nullable=True)
        )
        batch.add_column(
            sa.Column("retry_count", sa.Integer(), nullable=False, server_default="0")
        )
        batch.create_unique_constraint(
            "uq_import_jobs_tenant_source_dedupe",
            ["tenant_id", "source", "dedupe_key"],
        )
        batch.create_foreign_key(
            "fk_import_jobs_retry_parent",
            "import_jobs",
            ["retry_of_import_id"],
            ["id"],
            ondelete="RESTRICT",
        )
        batch.create_check_constraint(
            "ck_import_jobs_duplicates_nonnegative",
            "records_duplicates >= 0",
        )
        batch.create_check_constraint(
            "ck_import_jobs_review_nonnegative",
            "records_review_required >= 0",
        )
        batch.create_check_constraint(
            "ck_import_jobs_retry_nonnegative",
            "retry_count >= 0",
        )


def downgrade() -> None:
    with op.batch_alter_table("import_jobs") as batch:
        batch.drop_constraint("ck_import_jobs_review_nonnegative", type_="check")
        batch.drop_constraint("ck_import_jobs_duplicates_nonnegative", type_="check")
        batch.drop_constraint("ck_import_jobs_retry_nonnegative", type_="check")
        batch.drop_constraint("fk_import_jobs_retry_parent", type_="foreignkey")
        batch.drop_constraint("uq_import_jobs_tenant_source_dedupe", type_="unique")
        batch.drop_column("retry_of_import_id")
        batch.drop_column("retry_count")
        batch.drop_column("retryable")
        batch.drop_column("records_review_required")
        batch.drop_column("records_duplicates")
        batch.drop_column("dedupe_key")
