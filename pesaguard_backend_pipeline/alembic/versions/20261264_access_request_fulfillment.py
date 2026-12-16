"""Allow access requests to record successful invitation activation."""

from alembic import op


revision = "20261264_access_request_fulfillment"
down_revision = "20261263_access_request_role"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("assisted_onboarding_requests") as batch:
        batch.drop_constraint("ck_assisted_request_status", type_="check")
        batch.create_check_constraint(
            "ck_assisted_request_status",
            "status IN ('RECEIVED', 'CONTACT_PENDING', 'CONTACTED', 'IN_PROGRESS', "
            "'ON_HOLD', 'APPROVED', 'REJECTED', 'CONVERTED_TO_CASE', 'FULFILLED', "
            "'CLOSED', 'DUPLICATE', 'SPAM')",
        )


def downgrade() -> None:
    with op.batch_alter_table("assisted_onboarding_requests") as batch:
        batch.drop_constraint("ck_assisted_request_status", type_="check")
        batch.create_check_constraint(
            "ck_assisted_request_status",
            "status IN ('RECEIVED', 'CONTACT_PENDING', 'CONTACTED', 'IN_PROGRESS', "
            "'ON_HOLD', 'APPROVED', 'REJECTED', 'CONVERTED_TO_CASE', "
            "'CLOSED', 'DUPLICATE', 'SPAM')",
        )
