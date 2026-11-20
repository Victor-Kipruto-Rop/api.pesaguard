"""Add database enforcement for at most one active OTP challenge."""

from alembic import op


revision = "20261120_add_active_otp_uniqueness"
down_revision = "20260912_convert_money_to_numeric"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE UNIQUE INDEX uq_communication_otp_active
        ON communication_otp_challenges (tenant_id, recipient, purpose)
        WHERE consumed_at IS NULL
        """
    )


def downgrade() -> None:
    op.execute("DROP INDEX uq_communication_otp_active")
