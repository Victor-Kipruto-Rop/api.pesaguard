"""Add tenant notification preferences and durable digest aggregation."""
from alembic import op
import sqlalchemy as sa
revision = "20261115_notification_engine"
down_revision = "20261114_user_notification_inbox"
branch_labels = None
depends_on = None

def upgrade() -> None:
    op.create_table("tenant_notification_settings",
        sa.Column("id", sa.String(64), primary_key=True), sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("digest_frequency", sa.String(16), nullable=False, server_default="daily"),
        sa.Column("timezone", sa.String(64), nullable=False, server_default="Africa/Nairobi"),
        sa.Column("high_value_threshold", sa.Numeric(20,4), nullable=False, server_default="100000.00"),
        sa.Column("currency", sa.String(3), nullable=False, server_default="KES"),
        sa.Column("channels_enabled", sa.JSON(), nullable=False, server_default=sa.text("""'{"in_app":true,"email":true,"sms":true,"webhook":false}'""")),
        sa.Column("recipient_user_ids", sa.JSON(), nullable=False, server_default=sa.text("'[]'")),
        sa.Column("email_hourly_limit", sa.Integer(), nullable=False, server_default="12"),
        sa.Column("sms_hourly_limit", sa.Integer(), nullable=False, server_default="30"),
        sa.Column("webhook_hourly_limit", sa.Integer(), nullable=False, server_default="120"),
        sa.Column("quiet_hours_start", sa.String(5)), sa.Column("quiet_hours_end", sa.String(5)),
        sa.Column("enabled", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("tenant_id", name="uq_tenant_notification_settings_tenant"),
        sa.CheckConstraint("digest_frequency IN ('realtime','hourly','daily','weekly')", name="ck_notification_digest_frequency"),
        sa.CheckConstraint("email_hourly_limit >= 0 AND sms_hourly_limit >= 0 AND webhook_hourly_limit >= 0", name="ck_notification_channel_limits"),
        sa.CheckConstraint("high_value_threshold >= 0", name="ck_notification_threshold_nonnegative"))
    op.create_table("notification_digests",
        sa.Column("id", sa.String(64), primary_key=True), sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("recipient", sa.String(255), nullable=False), sa.Column("frequency", sa.String(16), nullable=False),
        sa.Column("currency", sa.String(3), nullable=False, server_default="KES"),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False), sa.Column("window_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="collecting"),
        sa.Column("event_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("successful_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("failed_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("total_amount", sa.Numeric(24,4), nullable=False, server_default="0"),
        sa.Column("highest_amount", sa.Numeric(20,4)), sa.Column("highest_event_id", sa.String(128)),
        sa.Column("notification_id", sa.String(64), sa.ForeignKey("communication_notifications.id")),
        sa.Column("failure_reason", sa.Text()),
        sa.Column("attempt_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("next_attempt_at", sa.DateTime(timezone=True)),
        sa.Column("queued_at", sa.DateTime(timezone=True)), sa.Column("sent_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("tenant_id","recipient","frequency","window_start","currency",name="uq_notification_digest_window_currency"),
        sa.CheckConstraint("status IN ('collecting','ready','queued','sent','failed')",name="ck_notification_digest_status"))
    op.create_index("ix_notification_digest_due","notification_digests",["status","window_end"])
    op.create_index("ix_notification_digest_retry_due","notification_digests",["status","next_attempt_at","window_end"])
    op.create_table("notification_digest_items",
        sa.Column("id",sa.String(64),primary_key=True),sa.Column("digest_id",sa.String(64),sa.ForeignKey("notification_digests.id",ondelete="CASCADE"),nullable=False),
        sa.Column("tenant_id",sa.String(128),nullable=False),sa.Column("event_id",sa.String(128),nullable=False),
        sa.Column("recipient",sa.String(255),nullable=False),sa.Column("amount",sa.Numeric(20,4),nullable=False,server_default="0"),
        sa.Column("currency",sa.String(3),nullable=False),sa.Column("outcome",sa.String(24),nullable=False),
        sa.Column("event_type",sa.String(96),nullable=False),sa.Column("occurred_at",sa.DateTime(timezone=True),nullable=False),
        sa.Column("payload",sa.JSON(),nullable=False,server_default=sa.text("'{}'")),
        sa.Column("created_at",sa.DateTime(timezone=True),nullable=False,server_default=sa.func.now()),
        sa.UniqueConstraint("tenant_id","event_id","recipient",name="uq_notification_digest_event_recipient"))
    op.create_index("ix_notification_digest_items_digest","notification_digest_items",["digest_id","created_at"])

def downgrade() -> None:
    op.drop_index("ix_notification_digest_items_digest",table_name="notification_digest_items")
    op.drop_table("notification_digest_items")
    op.drop_index("ix_notification_digest_retry_due",table_name="notification_digests")
    op.drop_index("ix_notification_digest_due",table_name="notification_digests")
    op.drop_table("notification_digests")
    op.drop_table("tenant_notification_settings")
