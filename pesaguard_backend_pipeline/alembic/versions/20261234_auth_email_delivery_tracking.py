"""Track provider acceptance and Resend delivery for auth emails."""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = "20261234_auth_email_delivery_tracking"
down_revision = "20261233_request_attachment_review"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("email_notifications", sa.Column("provider", sa.String(length=64), nullable=True))
    op.add_column(
        "email_notifications",
        sa.Column("provider_message_id", sa.String(length=255), nullable=True),
    )
    op.add_column(
        "email_notifications",
        sa.Column(
            "delivery_status",
            sa.String(length=32),
            nullable=False,
            server_default="unknown",
        ),
    )
    op.add_column(
        "email_notifications",
        sa.Column("correlation_id", sa.String(length=128), nullable=True),
    )
    op.add_column(
        "email_notifications",
        sa.Column("provider_accepted_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "email_notifications",
        sa.Column("delivered_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "email_notifications",
        sa.Column("failed_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "email_notifications",
        sa.Column("delivery_updated_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index(
        "ix_email_notifications_delivery_status",
        "email_notifications",
        ["tenant_id", "delivery_status", "created_at"],
    )
    op.create_index(
        "uq_email_notifications_provider_message_id",
        "email_notifications",
        ["provider", "provider_message_id"],
        unique=True,
    )


def downgrade() -> None:
    op.drop_index(
        "uq_email_notifications_provider_message_id",
        table_name="email_notifications",
    )
    op.drop_index(
        "ix_email_notifications_delivery_status",
        table_name="email_notifications",
    )
    op.drop_column("email_notifications", "delivery_updated_at")
    op.drop_column("email_notifications", "failed_at")
    op.drop_column("email_notifications", "delivered_at")
    op.drop_column("email_notifications", "provider_accepted_at")
    op.drop_column("email_notifications", "correlation_id")
    op.drop_column("email_notifications", "delivery_status")
    op.drop_column("email_notifications", "provider_message_id")
    op.drop_column("email_notifications", "provider")
