"""Add durable, tenant- and user-scoped FCM delivery intents."""
from alembic import op
import sqlalchemy as sa

revision = "20261104_add_fcm_push_outbox"
down_revision = "20261104_add_device_fcm_tokens"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "fcm_push_outbox",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("user_id", sa.String(length=128), nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("event_id", sa.String(length=128), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False, server_default="pending"),
        sa.Column("attempt_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("max_attempts", sa.Integer(), nullable=False, server_default="5"),
        sa.Column("available_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("leased_by", sa.String(length=128), nullable=True),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.String(length=500), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("tenant_id", "user_id", "event_id", name="uq_fcm_push_tenant_user_event"),
        sa.CheckConstraint("status IN ('pending', 'leased', 'retrying', 'completed', 'dead_letter')", name="ck_fcm_push_outbox_status"),
        sa.CheckConstraint("attempt_count >= 0 AND max_attempts > 0", name="ck_fcm_push_outbox_attempts"),
    )
    op.create_index("ix_fcm_push_outbox_due", "fcm_push_outbox", ["status", "available_at"])
    op.create_index("ix_fcm_push_outbox_lease", "fcm_push_outbox", ["lease_expires_at"])
    op.create_index("ix_fcm_push_outbox_tenant_user", "fcm_push_outbox", ["tenant_id", "user_id", "created_at"])


def downgrade() -> None:
    op.drop_index("ix_fcm_push_outbox_tenant_user", table_name="fcm_push_outbox")
    op.drop_index("ix_fcm_push_outbox_lease", table_name="fcm_push_outbox")
    op.drop_index("ix_fcm_push_outbox_due", table_name="fcm_push_outbox")
    op.drop_table("fcm_push_outbox")
