"""Retire partner/referral as an onboarding acquisition channel."""

from alembic import op


revision = "20261216_remove_partner_acquisition"
down_revision = "20261215_two_onboarding_methods"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "UPDATE partner_referrals SET status = 'revoked', "
        "revoked_at = COALESCE(revoked_at, CURRENT_TIMESTAMP) "
        "WHERE status = 'active'"
    )
    op.execute(
        "UPDATE onboarding_partners SET status = 'revoked', "
        "updated_at = CURRENT_TIMESTAMP "
        "WHERE status IN ('pending', 'active', 'suspended')"
    )


def downgrade() -> None:
    raise RuntimeError(
        "Retiring partner acquisition is intentionally irreversible; "
        "historical partner/referral records remain preserved."
    )
