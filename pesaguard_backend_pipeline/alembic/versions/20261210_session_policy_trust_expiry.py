"""Expire device trust and persist role-based session policy metadata."""

from alembic import op
import sqlalchemy as sa


revision = "20261210_session_policy_trust_expiry"
down_revision = "20261209_onboarding_application_submissions"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "user_devices",
        sa.Column("trusted_expires_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("user_devices", "trusted_expires_at")
