"""Track verified and deduplicated Resend delivery webhooks."""

from alembic import op
import sqlalchemy as sa

revision = "20261106_status_resend_events"
down_revision = "20261106_status_subscription_preferences"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "public_status_email_webhook_events",
        sa.Column("provider_event_id", sa.String(length=128), primary_key=True),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("provider_email_id", sa.String(length=128), nullable=True),
        sa.Column("recipient_hash", sa.String(length=64), nullable=True),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index(
        "ix_public_status_email_webhook_email",
        "public_status_email_webhook_events",
        ["provider_email_id"],
    )
    op.create_index(
        "ix_public_status_email_webhook_received",
        "public_status_email_webhook_events",
        ["received_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_public_status_email_webhook_received", table_name="public_status_email_webhook_events")
    op.drop_index("ix_public_status_email_webhook_email", table_name="public_status_email_webhook_events")
    op.drop_table("public_status_email_webhook_events")
