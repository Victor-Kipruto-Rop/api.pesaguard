"""Allow only one restart per withdrawn application and tenant."""

from alembic import op
import sqlalchemy as sa


revision = "20261285_unique_onboarding_restart_origin"
down_revision = "20261284_merge_public_contact_heads"
branch_labels = None
depends_on = None


def upgrade() -> None:
    duplicate = op.get_bind().execute(sa.text("""
        SELECT tenant_id, previous_submission_id
        FROM onboarding_reapplications
        GROUP BY tenant_id, previous_submission_id
        HAVING count(*) > 1
        LIMIT 1
    """)).first()
    if duplicate is not None:
        raise RuntimeError(
            "Duplicate onboarding restarts exist; review and resolve them before this migration."
        )
    with op.batch_alter_table("onboarding_reapplications") as batch:
        batch.create_unique_constraint(
            "uq_onboarding_reapplication_origin",
            ["tenant_id", "previous_submission_id"],
        )


def downgrade() -> None:
    with op.batch_alter_table("onboarding_reapplications") as batch:
        batch.drop_constraint("uq_onboarding_reapplication_origin", type_="unique")
