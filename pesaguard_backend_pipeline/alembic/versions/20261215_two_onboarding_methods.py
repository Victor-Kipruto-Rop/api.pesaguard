"""Restrict organization onboarding to self-service and assisted channels."""

from alembic import op


revision = "20261215_two_onboarding_methods"
down_revision = "20261214_onboarding_invitation_revocation"
branch_labels = None
depends_on = None

LEGACY_METHODS = (
    "'SELF_SERVICE', 'ASSISTED', 'INVITATION', "
    "'ADMIN_PROVISIONED', 'PARTNER_REFERRAL'"
)


def upgrade() -> None:
    op.execute(
        "UPDATE organizations SET onboarding_method = CASE "
        "WHEN onboarding_method IN ('INVITATION', 'ADMIN_PROVISIONED') THEN 'ASSISTED' "
        "WHEN onboarding_method = 'PARTNER_REFERRAL' THEN 'SELF_SERVICE' "
        "ELSE onboarding_method END"
    )
    op.execute(
        "UPDATE onboarding_submissions SET onboarding_method = CASE "
        "WHEN onboarding_method IN ('INVITATION', 'ADMIN_PROVISIONED') THEN 'ASSISTED' "
        "WHEN onboarding_method = 'PARTNER_REFERRAL' THEN 'SELF_SERVICE' "
        "ELSE onboarding_method END"
    )
    op.execute(
        "UPDATE organization_invitations SET status = 'revoked', "
        "revoked_at = CURRENT_TIMESTAMP "
        "WHERE invitation_type = 'onboarding_admin' "
        "AND assisted_case_id IS NULL AND status = 'pending'"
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
    with op.batch_alter_table("organizations") as batch:
        batch.drop_constraint("ck_organizations_onboarding_method", type_="check")
        batch.create_check_constraint(
            "ck_organizations_onboarding_method",
            f"onboarding_method IN ({LEGACY_METHODS})",
        )

    with op.batch_alter_table("onboarding_submissions") as batch:
        batch.drop_constraint("ck_onboarding_submission_method", type_="check")
        batch.create_check_constraint(
            "ck_onboarding_submission_method",
            f"onboarding_method IN ({LEGACY_METHODS})",
        )
