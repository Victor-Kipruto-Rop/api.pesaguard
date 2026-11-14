"""Add per-user in-app notification inbox."""

from alembic import op
import sqlalchemy as sa

revision = "20261114_user_notification_inbox"
down_revision = "20261113_textbee_two_way_sms"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "user_notifications",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("user_id", sa.String(length=128), nullable=False),
        sa.Column("category", sa.String(length=48), nullable=False, server_default="system"),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("resource_type", sa.String(length=64), nullable=True),
        sa.Column("resource_id", sa.String(length=128), nullable=True),
        sa.Column("action_url", sa.String(length=512), nullable=True),
        sa.Column("metadata", sa.JSON(), nullable=False, server_default=sa.text("'{}'")),
        sa.Column("read_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_user_notification_tenant_nonempty"),
        sa.CheckConstraint("user_id IS NOT NULL AND user_id <> ''", name="ck_user_notification_user_nonempty"),
    )
    op.create_index(
        "ix_user_notification_inbox",
        "user_notifications",
        ["tenant_id", "user_id", "created_at"],
    )
    op.create_index(
        "ix_user_notification_unread",
        "user_notifications",
        ["tenant_id", "user_id", "read_at", "created_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_user_notification_unread", table_name="user_notifications")
    op.drop_index("ix_user_notification_inbox", table_name="user_notifications")
    op.drop_table("user_notifications")
