"""Persist the timezone used to interpret expected-payment dates."""

from alembic import op
import sqlalchemy as sa


revision = "20261281_expected_ledger_timezone"
down_revision = "20261280_reconciliation_transaction_records"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "import_jobs",
        sa.Column("expected_at_timezone", sa.String(length=64), nullable=True),
    )


def downgrade() -> None:
    connection = op.get_bind()
    has_timezone_snapshots = connection.execute(
        sa.text(
            "SELECT 1 FROM import_jobs "
            "WHERE expected_at_timezone IS NOT NULL LIMIT 1"
        )
    ).first()
    if has_timezone_snapshots is not None:
        raise RuntimeError(
            "Expected-payment timezone snapshots exist; downgrade would discard them."
        )
    op.drop_column("import_jobs", "expected_at_timezone")
