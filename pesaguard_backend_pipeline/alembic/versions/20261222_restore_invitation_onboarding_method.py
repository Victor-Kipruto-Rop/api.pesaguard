"""Normalize invitation capability without creating a third onboarding method."""

from alembic import op


revision = "20261222_restore_invitation_onboarding_method"
down_revision = "20261123_complete_customer_lifecycle"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "UPDATE organizations SET onboarding_method = 'ASSISTED' "
        "WHERE onboarding_method = 'INVITATION'"
    )
    op.execute(
        "UPDATE onboarding_submissions SET onboarding_method = 'ASSISTED' "
        "WHERE onboarding_method = 'INVITATION'"
    )
    with op.batch_alter_table("organizations") as batch:
        batch.drop_constraint("ck_organizations_onboarding_method", type_="check")
        batch.create_check_constraint(
            "ck_organizations_onboarding_method",
            "onboarding_method IN ('SELF_SERVICE', 'ASSISTED')",
        )

    with op.batch_alter_table("onboarding_submissions") as batch:
        batch.drop_constraint("ck_onboarding_submission_method", type_="check")
        batch.create_check_constraint(
            "ck_onboarding_submission_method",
            "onboarding_method IN ('SELF_SERVICE', 'ASSISTED')",
        )


def downgrade() -> None:
    op.execute(
        "UPDATE organizations SET onboarding_method = 'ASSISTED' "
        "WHERE onboarding_method = 'INVITATION'"
    )
    op.execute(
        "UPDATE onboarding_submissions SET onboarding_method = 'ASSISTED' "
        "WHERE onboarding_method = 'INVITATION'"
    )
    with op.batch_alter_table("organizations") as batch:
        batch.drop_constraint("ck_organizations_onboarding_method", type_="check")
        batch.create_check_constraint(
            "ck_organizations_onboarding_method",
            "onboarding_method IN ('SELF_SERVICE', 'ASSISTED')",
        )
    with op.batch_alter_table("onboarding_submissions") as batch:
        batch.drop_constraint("ck_onboarding_submission_method", type_="check")
        batch.create_check_constraint(
            "ck_onboarding_submission_method",
            "onboarding_method IN ('SELF_SERVICE', 'ASSISTED')",
        )
