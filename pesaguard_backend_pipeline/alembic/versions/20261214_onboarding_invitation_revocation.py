"""Persist invitation revocation timestamps."""

from alembic import op
import sqlalchemy as sa


revision = "20261214_onboarding_invitation_revocation"
down_revision = "20261213_assisted_onboarding_requests"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "organization_invitations",
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("organization_invitations", "revoked_at")
