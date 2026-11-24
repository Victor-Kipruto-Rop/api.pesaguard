"""Expand assisted-onboarding case states for the canonical workflow."""

from alembic import op


revision = "20261216_expand_assisted_case_states"
down_revision = "20261215_two_onboarding_methods"
branch_labels = None
depends_on = None


CASE_STATES = (
    "'open', 'information_collection', 'document_collection', "
    "'administrator_pending', 'awaiting_administrator', 'invitation_sent', "
    "'awaiting_admin_review', 'admin_review_in_progress', 'ready_for_submission', "
    "'in_progress', 'submitted', 'under_review', 'action_required', 'approved', "
    "'provisioning', 'active', 'rejected', 'withdrawn', 'closed', 'cancelled'"
)


def upgrade() -> None:
    with op.batch_alter_table("assisted_onboarding_cases") as batch:
        batch.drop_constraint("ck_assisted_onboarding_status", type_="check")
        batch.create_check_constraint(
            "ck_assisted_onboarding_status",
            f"status IN ({CASE_STATES})",
        )


def downgrade() -> None:
    op.execute(
        "UPDATE assisted_onboarding_cases SET status = 'in_progress' "
        "WHERE status NOT IN ('open', 'awaiting_administrator', 'in_progress', "
        "'submitted', 'closed', 'cancelled')"
    )
    with op.batch_alter_table("assisted_onboarding_cases") as batch:
        batch.drop_constraint("ck_assisted_onboarding_status", type_="check")
        batch.create_check_constraint(
            "ck_assisted_onboarding_status",
            "status IN ('open', 'awaiting_administrator', 'in_progress', "
            "'submitted', 'closed', 'cancelled')",
        )
