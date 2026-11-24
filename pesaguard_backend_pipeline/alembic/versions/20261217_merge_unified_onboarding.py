"""Merge the assisted-case and partner-acquisition migration heads."""

from alembic import op


revision = "20261217_merge_unified_onboarding"
down_revision = (
    "20261216_expand_assisted_case_states",
    "20261216_remove_partner_acquisition",
)
branch_labels = None
depends_on = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass
