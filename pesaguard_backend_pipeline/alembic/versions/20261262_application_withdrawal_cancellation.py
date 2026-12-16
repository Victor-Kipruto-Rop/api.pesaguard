"""Allow explicit cancellation of onboarding review side effects."""

from alembic import op
import sqlalchemy as sa


revision = "20261262_application_withdrawal_cancellation"
down_revision = "20261261_scope_workflows_and_imports"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("onboarding_provisioning_jobs") as batch:
        batch.drop_constraint("ck_onboarding_provisioning_status", type_="check")
        batch.create_check_constraint(
            "ck_onboarding_provisioning_status",
            "status IN ('queued', 'processing', 'completed', 'failed', 'cancelled')",
        )
    with op.batch_alter_table("onboarding_verification_requests") as batch:
        batch.drop_constraint("ck_onboarding_verification_request_status", type_="check")
        batch.create_check_constraint(
            "ck_onboarding_verification_request_status",
            "status IN ('REQUESTED', 'SUBMITTED', 'UNDER_REVIEW', 'SATISFIED', 'REJECTED', 'CANCELLED')",
        )


def downgrade() -> None:
    with op.batch_alter_table("onboarding_verification_requests") as batch:
        batch.drop_constraint("ck_onboarding_verification_request_status", type_="check")
        batch.create_check_constraint(
            "ck_onboarding_verification_request_status",
            "status IN ('REQUESTED', 'SUBMITTED', 'UNDER_REVIEW', 'SATISFIED', 'REJECTED')",
        )
    with op.batch_alter_table("onboarding_provisioning_jobs") as batch:
        batch.drop_constraint("ck_onboarding_provisioning_status", type_="check")
        batch.create_check_constraint(
            "ck_onboarding_provisioning_status",
            "status IN ('queued', 'processing', 'completed', 'failed')",
        )
