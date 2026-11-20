"""Add privacy-preserving per-email password-reset request limits."""

from alembic import op
import sqlalchemy as sa


revision = "20261130_password_reset_limits"
down_revision = "20261129_add_org_onboarding"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "iam_password_reset_request_limits",
        sa.Column("email_hash", sa.String(length=64), primary_key=True),
        sa.Column("window_started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("request_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_requested_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint("request_count >= 0", name="ck_password_reset_request_count_nonnegative"),
    )


def downgrade() -> None:
    op.drop_table("iam_password_reset_request_limits")
