"""Persist requested tenant role for public access requests."""

from alembic import op
import sqlalchemy as sa


revision = "20261263_access_request_role"
down_revision = "20261262_application_withdrawal_cancellation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("assisted_onboarding_requests") as batch:
        batch.add_column(sa.Column("requested_role", sa.String(length=24), nullable=False, server_default="owner"))
        batch.create_check_constraint(
            "ck_assisted_request_requested_role",
            "requested_role IN ('owner', 'analyst', 'auditor')",
        )


def downgrade() -> None:
    with op.batch_alter_table("assisted_onboarding_requests") as batch:
        batch.drop_constraint("ck_assisted_request_requested_role", type_="check")
        batch.drop_column("requested_role")
