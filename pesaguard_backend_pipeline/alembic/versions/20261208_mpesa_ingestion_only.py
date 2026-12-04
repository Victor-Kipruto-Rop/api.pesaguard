"""Disable Daraja execution services without deleting historical records."""

from alembic import op
import sqlalchemy as sa


revision = "20261208_mpesa_ingestion_only"
down_revision = "20261207_mpesa_operations"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        sa.text(
            "UPDATE mpesa_service_configurations "
            "SET requirement_status = 'NOT_DETECTED', "
            "configuration_status = 'NOT_DETECTED', "
            "authorization_status = 'NOT_DETECTED', "
            "verification_status = 'NOT_DETECTED', "
            "operational_status = 'DISABLED', enabled = false, "
            "detection_reason = 'Payment execution is outside PesaGuard product scope', "
            "updated_at = CURRENT_TIMESTAMP "
            "WHERE service_code IN ('STK_PUSH', 'B2C', 'B2B', 'REVERSAL')"
        )
    )


def downgrade() -> None:
    raise RuntimeError(
        "The ingestion-only scope migration is intentionally irreversible: "
        "restoring execution state could re-enable payment initiation."
    )
