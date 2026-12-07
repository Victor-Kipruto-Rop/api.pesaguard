"""Persist payment method metadata on expected payments."""

from alembic import op
import sqlalchemy as sa


revision = "20261282_expected_payment_method"
down_revision = "20261281_expected_ledger_timezone"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "expected_ledger_entries",
        sa.Column("payment_method", sa.String(length=32), nullable=True),
    )


def downgrade() -> None:
    connection = op.get_bind()
    if connection.execute(
        sa.text(
            "SELECT 1 FROM expected_ledger_entries "
            "WHERE payment_method IS NOT NULL LIMIT 1"
        )
    ).first() is not None:
        raise RuntimeError(
            "Expected-payment method metadata exists; downgrade would discard it."
        )
    op.drop_column("expected_ledger_entries", "payment_method")
