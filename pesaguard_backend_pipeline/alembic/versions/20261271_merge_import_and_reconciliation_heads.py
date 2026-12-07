"""Merge import-ingestion and reconciliation migration heads."""


revision = "20261271_merge_import_and_reconciliation_heads"
down_revision = (
    "20261270_import_deduplication_and_retry",
    "20261270_auditable_reconciliation_runs",
)
branch_labels = None
depends_on = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass
