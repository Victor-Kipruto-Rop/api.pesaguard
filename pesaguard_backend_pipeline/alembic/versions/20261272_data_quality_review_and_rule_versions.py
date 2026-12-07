"""Persist versioned quality decisions and authorized quarantine review."""

from alembic import op
import sqlalchemy as sa


revision = "20261272_data_quality_review_and_rule_versions"
down_revision = "20261271_merge_import_and_reconciliation_heads"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "transaction_provenances",
        sa.Column("quality_rule_version", sa.String(length=64), nullable=False, server_default="transaction-v2"),
    )
    op.add_column("quarantine_records", sa.Column("organization_id", sa.String(length=128), nullable=True))
    op.add_column("quarantine_records", sa.Column("source_type", sa.String(length=64), nullable=True))
    op.add_column("quarantine_records", sa.Column("source_import_id", sa.String(), nullable=True))
    op.add_column("quarantine_records", sa.Column("source_record_number", sa.Integer(), nullable=True))
    op.add_column(
        "quarantine_records",
        sa.Column("quality_rule_version", sa.String(length=64), nullable=False, server_default="transaction-v2"),
    )
    op.add_column("quarantine_records", sa.Column("normalized_payload", sa.JSON(), nullable=True))
    op.add_column(
        "quarantine_records",
        sa.Column("status", sa.String(length=24), nullable=False, server_default="quarantined"),
    )
    op.add_column("quarantine_records", sa.Column("reviewed_by", sa.String(), nullable=True))
    op.add_column("quarantine_records", sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("quarantine_records", sa.Column("review_reason", sa.String(length=512), nullable=True))
    op.add_column("quarantine_records", sa.Column("review_action", sa.String(length=32), nullable=True))
    op.add_column("quarantine_records", sa.Column("correction_payload", sa.JSON(), nullable=True))
    op.add_column("quarantine_records", sa.Column("reprocessed_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("quarantine_records", sa.Column("reprocessed_transaction_id", sa.String(length=128), nullable=True))
    with op.batch_alter_table("quarantine_records") as batch_op:
        batch_op.create_check_constraint(
            "ck_quarantine_status",
            "status IN ('quarantined', 'rejected', 'corrected', 'reprocessing', 'reprocessed', 'reprocess_failed')",
        )
    op.create_index(
        "ix_quarantine_tenant_org_status",
        "quarantine_records",
        ["tenant_id", "organization_id", "status", "created_at"],
    )
    op.create_index(
        "ix_quarantine_import_record",
        "quarantine_records",
        ["tenant_id", "source_import_id", "source_record_number"],
    )


def downgrade() -> None:
    op.drop_index("ix_quarantine_import_record", table_name="quarantine_records")
    op.drop_index("ix_quarantine_tenant_org_status", table_name="quarantine_records")
    with op.batch_alter_table("quarantine_records") as batch_op:
        batch_op.drop_constraint("ck_quarantine_status", type_="check")
    for column in (
        "reprocessed_transaction_id", "reprocessed_at", "correction_payload",
        "review_action", "review_reason", "reviewed_at", "reviewed_by",
        "status", "normalized_payload", "quality_rule_version",
        "source_record_number", "source_import_id", "source_type", "organization_id",
    ):
        op.drop_column("quarantine_records", column)
    op.drop_column("transaction_provenances", "quality_rule_version")
