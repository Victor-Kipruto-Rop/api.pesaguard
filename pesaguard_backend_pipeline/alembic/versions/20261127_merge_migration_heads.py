"""Merge the status, SMS, and onboarding migration heads."""


revision = "20261127_merge_migration_heads"
down_revision = (
    "20261106_status_resend_events",
    "20261113_textbee_two_way_sms",
    "20261126_add_onboarding_evidence_documents",
    "20261120_add_active_otp_uniqueness",
)
branch_labels = None
depends_on = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass
