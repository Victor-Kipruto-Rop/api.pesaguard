"""Add explicit cancellation and inactivity expiration to access requests."""

from alembic import op
import sqlalchemy as sa


revision = "20261265_access_request_lifecycle"
down_revision = "20261264_access_request_fulfillment"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("assisted_onboarding_requests") as batch:
        batch.drop_constraint("ck_assisted_request_status", type_="check")
        batch.create_check_constraint(
            "ck_assisted_request_status",
            "status IN ('RECEIVED', 'CONTACT_PENDING', 'CONTACTED', 'IN_PROGRESS', "
            "'ON_HOLD', 'APPROVED', 'REJECTED', 'CONVERTED_TO_CASE', 'FULFILLED', "
            "'CLOSED', 'CANCELLED', 'EXPIRED', 'DUPLICATE', 'SPAM')",
        )
        batch.add_column(sa.Column("expired_at", sa.DateTime(timezone=True), nullable=True))
        batch.create_index("ix_assisted_request_status_updated", ["status", "updated_at"])


def downgrade() -> None:
    bind = op.get_bind()
    unsupported = bind.execute(
        sa.text(
            "SELECT COUNT(*) FROM assisted_onboarding_requests "
            "WHERE status IN ('CANCELLED', 'EXPIRED')"
        )
    ).scalar_one()
    if unsupported:
        raise RuntimeError(
            "Cannot downgrade access-request lifecycle while cancelled or expired requests exist."
        )
    with op.batch_alter_table("assisted_onboarding_requests") as batch:
        batch.drop_index("ix_assisted_request_status_updated")
        batch.drop_column("expired_at")
        batch.drop_constraint("ck_assisted_request_status", type_="check")
        batch.create_check_constraint(
            "ck_assisted_request_status",
            "status IN ('RECEIVED', 'CONTACT_PENDING', 'CONTACTED', 'IN_PROGRESS', "
            "'ON_HOLD', 'APPROVED', 'REJECTED', 'CONVERTED_TO_CASE', 'FULFILLED', "
            "'CLOSED', 'DUPLICATE', 'SPAM')",
        )
