"""Merge the M-Pesa ingestion-only and import identity migration heads."""

from alembic import op


revision = "20261247_merge_mpesa_heads"
down_revision = (
    "20261208_mpesa_ingestion_only",
    "20261246_import_job_uploader_identity",
)
branch_labels = None
depends_on = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass
