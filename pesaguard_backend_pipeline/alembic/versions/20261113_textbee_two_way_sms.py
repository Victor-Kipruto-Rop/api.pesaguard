"""Add Textbee device mappings and two-way SMS conversations."""
from alembic import op
import sqlalchemy as sa

revision = "20261113_textbee_two_way_sms"
down_revision = "20261106_status_subscription_preferences"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "communication_sms_devices",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("provider", sa.String(32), nullable=False, server_default="textbee"),
        sa.Column("provider_device_id", sa.String(128), nullable=False),
        sa.Column("inbox_number", sa.String(32), nullable=False),
        sa.Column("sim_subscription_id", sa.Integer()),
        sa.Column("enabled", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("is_default", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_history_sweep_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("provider", "provider_device_id", name="uq_communication_sms_device_provider_id"),
        sa.CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_communication_sms_device_tenant"),
    )
    op.create_index(
        "ix_communication_sms_device_tenant_enabled",
        "communication_sms_devices",
        ["tenant_id", "enabled"],
    )
    op.create_index(
        "uq_communication_sms_device_default_per_tenant",
        "communication_sms_devices",
        ["tenant_id"],
        unique=True,
        postgresql_where=sa.text("is_default = 1"),
        sqlite_where=sa.text("is_default = 1"),
    )
    op.create_table(
        "communication_conversations",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("device_id", sa.String(64), sa.ForeignKey("communication_sms_devices.id"), nullable=False),
        sa.Column("contact_phone", sa.String(32), nullable=False),
        sa.Column("status", sa.String(24), nullable=False, server_default="open"),
        sa.Column("automation_enabled", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("assigned_agent_id", sa.String(128)),
        sa.Column("subject", sa.String(255)),
        sa.Column("last_message_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("tenant_id", "device_id", "contact_phone", name="uq_communication_conversation_contact"),
        sa.CheckConstraint("status IN ('open', 'assigned', 'waiting', 'resolved', 'closed')", name="ck_communication_conversation_status"),
    )
    op.create_index(
        "ix_communication_conversation_tenant_status",
        "communication_conversations",
        ["tenant_id", "status", "updated_at"],
    )
    op.create_index(
        "ix_communication_conversation_assignee",
        "communication_conversations",
        ["tenant_id", "assigned_agent_id", "status"],
    )
    op.create_table(
        "communication_conversation_messages",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("conversation_id", sa.String(64), sa.ForeignKey("communication_conversations.id"), nullable=False),
        sa.Column("provider", sa.String(32), nullable=False, server_default="textbee"),
        sa.Column("provider_message_id", sa.String(255)),
        sa.Column("direction", sa.String(16), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("status", sa.String(32), nullable=False, server_default="received"),
        sa.Column("sender_phone", sa.String(32)),
        sa.Column("recipient_phone", sa.String(32)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("provider", "provider_message_id", name="uq_communication_conversation_provider_message"),
        sa.CheckConstraint("direction IN ('inbound', 'outbound')", name="ck_communication_conversation_message_direction"),
    )
    op.create_index(
        "ix_communication_conversation_message_tenant_conversation",
        "communication_conversation_messages",
        ["tenant_id", "conversation_id", "created_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_communication_conversation_message_tenant_conversation", table_name="communication_conversation_messages")
    op.drop_table("communication_conversation_messages")
    op.drop_index("ix_communication_conversation_assignee", table_name="communication_conversations")
    op.drop_index("ix_communication_conversation_tenant_status", table_name="communication_conversations")
    op.drop_table("communication_conversations")
    op.drop_index("uq_communication_sms_device_default_per_tenant", table_name="communication_sms_devices")
    op.drop_index("ix_communication_sms_device_tenant_enabled", table_name="communication_sms_devices")
    op.drop_table("communication_sms_devices")
