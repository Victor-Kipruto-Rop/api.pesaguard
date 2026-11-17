"""Merge status email and TextBee schema heads.

Revision ID: 20261117_merge_status_delivery_heads
Revises: 20261106_status_resend_events, 20261113_textbee_two_way_sms
Create Date: 2026-11-17
"""

revision = "20261117_merge_status_delivery_heads"
down_revision = (
    "20261106_status_resend_events",
    "20261113_textbee_two_way_sms",
)
branch_labels = None
depends_on = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass
