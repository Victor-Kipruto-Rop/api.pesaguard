"""Add category preferences and provider tracking to status subscriptions."""

from alembic import op
import sqlalchemy as sa

revision = "20261106_status_subscription_preferences"
down_revision = "20261106_status_ops_audit"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "public_status_subscriptions",
        sa.Column("notification_preferences", sa.JSON(), nullable=False,
                  server_default=sa.text("""'{"service_status": true, "incidents": true, "maintenance": true} '""")),
    )
    op.add_column(
        "public_status_subscriptions",
        sa.Column("last_status_snapshot", sa.JSON(), nullable=True),
    )
    op.add_column(
        "public_status_subscriptions",
        sa.Column("last_provider_message_id", sa.String(length=255), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("public_status_subscriptions", "last_provider_message_id")
    op.drop_column("public_status_subscriptions", "last_status_snapshot")
    op.drop_column("public_status_subscriptions", "notification_preferences")
