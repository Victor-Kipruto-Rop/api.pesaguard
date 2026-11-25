"""Add runtime tables that were implemented after the original migration chain."""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = "20261227_add_missing_runtime_tables"
down_revision = "20261226_discrepancy_event_immutability"
branch_labels = None
depends_on = None


def _has_table(inspector: sa.Inspector, name: str) -> bool:
    return inspector.has_table(name)


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())

    if not _has_table(inspector, "communication_sms_devices"):
        op.create_table(
            "communication_sms_devices",
            sa.Column("id", sa.String(64), primary_key=True),
            sa.Column("tenant_id", sa.String(128), nullable=False),
            sa.Column("provider", sa.String(32), nullable=False, server_default="disabled"),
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

    inspector = sa.inspect(op.get_bind())
    if not _has_table(inspector, "communication_conversations"):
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

    inspector = sa.inspect(op.get_bind())
    if not _has_table(inspector, "communication_conversation_messages"):
        op.create_table(
            "communication_conversation_messages",
            sa.Column("id", sa.String(64), primary_key=True),
            sa.Column("tenant_id", sa.String(128), nullable=False),
            sa.Column("conversation_id", sa.String(64), sa.ForeignKey("communication_conversations.id"), nullable=False),
            sa.Column("provider", sa.String(32), nullable=False, server_default="disabled"),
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

    missing_tables = (
        ("escalation_rules", [
            sa.Column("id", sa.String(), primary_key=True),
            sa.Column("tenant_id", sa.String(), nullable=False),
            sa.Column("name", sa.String(), nullable=False),
            sa.Column("description", sa.Text()),
            sa.Column("condition_field", sa.String(), nullable=False),
            sa.Column("condition_operator", sa.String(), nullable=False),
            sa.Column("condition_value", sa.String(), nullable=False),
            sa.Column("action", sa.String(), nullable=False),
            sa.Column("target", sa.String()),
            sa.Column("webhook_url", sa.String()),
            sa.Column("active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
            sa.Column("priority", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_escalation_rules_tenant_id_nonempty"),
        ]),
        ("internal_records", [
            sa.Column("internal_ref", sa.String(), primary_key=True),
            sa.Column("tenant_id", sa.String(), nullable=False, server_default="default"),
            sa.Column("amount", sa.Numeric(18, 2), nullable=False),
            sa.Column("phone_number", sa.String(), nullable=False),
            sa.Column("status", sa.String(), nullable=False),
            sa.Column("synced_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_internal_records_tenant_id_nonempty"),
        ]),
        ("on_call_rotations", [
            sa.Column("id", sa.String(), primary_key=True),
            sa.Column("tenant_id", sa.String(), nullable=False),
            sa.Column("operator_id", sa.String(), nullable=False),
            sa.Column("operator_name", sa.String()),
            sa.Column("operator_email", sa.String()),
            sa.Column("operator_phone", sa.String()),
            sa.Column("shift_start", sa.DateTime(timezone=True), nullable=False),
            sa.Column("shift_end", sa.DateTime(timezone=True), nullable=False),
            sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("false")),
            sa.Column("escalation_level", sa.Integer(), nullable=False, server_default="1"),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_on_call_rotations_tenant_id_nonempty"),
        ]),
        ("quarantine_records", [
            sa.Column("id", sa.String(), primary_key=True),
            sa.Column("tenant_id", sa.String(), nullable=False),
            sa.Column("transaction_id", sa.String()),
            sa.Column("provider_id", sa.String(), nullable=False),
            sa.Column("lineage_id", sa.String()),
            sa.Column("reason", sa.String(), nullable=False),
            sa.Column("failure_rule", sa.String()),
            sa.Column("payload", sa.JSON(), nullable=False),
            sa.Column("payload_sha256", sa.String(64), nullable=False),
            sa.Column("rejection_context", sa.JSON()),
            sa.Column("source_ip", sa.String()),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_quarantine_tenant_id_nonempty"),
        ]),
        ("service_credential_records", [
            sa.Column("id", sa.String(), primary_key=True),
            sa.Column("tenant_id", sa.String(), nullable=False, server_default="default"),
            sa.Column("service_name", sa.String(), nullable=False),
            sa.Column("credential_type", sa.String(32), nullable=False, server_default="workload"),
            sa.Column("credential_hash", sa.String(128), nullable=False, unique=True),
            sa.Column("status", sa.String(16), nullable=False, server_default="active"),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column("revoked_at", sa.DateTime(timezone=True)),
            sa.Column("revoked_by", sa.String()),
            sa.Column("reason", sa.String()),
            sa.Column("credential_metadata", sa.JSON()),
            sa.CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_service_credential_records_tenant_id_nonempty"),
            sa.CheckConstraint("status IN ('active', 'revoked', 'expired')", name="ck_service_credential_records_status"),
        ]),
        ("tenant_limits", [
            sa.Column("id", sa.String(), primary_key=True),
            sa.Column("tenant_id", sa.String(), nullable=False, server_default="default"),
            sa.Column("organization_id", sa.String(), nullable=False),
            sa.Column("metric_name", sa.String(), nullable=False),
            sa.Column("limit_value", sa.Float(), nullable=False, server_default="0"),
            sa.Column("period", sa.String(), nullable=False, server_default="monthly"),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.UniqueConstraint("tenant_id", "organization_id", "metric_name", "period", name="uq_tenant_limits_metric"),
            sa.CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_tenant_limits_tenant_id_nonempty"),
        ]),
        ("tenant_usage", [
            sa.Column("id", sa.String(), primary_key=True),
            sa.Column("tenant_id", sa.String(), nullable=False, server_default="default"),
            sa.Column("organization_id", sa.String(), nullable=False),
            sa.Column("metric_name", sa.String(), nullable=False),
            sa.Column("current_usage", sa.Float(), nullable=False, server_default="0"),
            sa.Column("period", sa.String(), nullable=False, server_default="monthly"),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.UniqueConstraint("tenant_id", "organization_id", "metric_name", "period", name="uq_tenant_usage_metric"),
            sa.CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_tenant_usage_tenant_id_nonempty"),
        ]),
        ("webhook_deliveries", [
            sa.Column("id", sa.String(), primary_key=True),
            sa.Column("tenant_id", sa.String(), nullable=False, server_default="default"),
            sa.Column("webhook_id", sa.String(), nullable=False),
            sa.Column("event_type", sa.String(), nullable=False),
            sa.Column("payload", sa.JSON(), nullable=False),
            sa.Column("status", sa.String(), nullable=False),
            sa.Column("response_status", sa.Integer()),
            sa.Column("response_body", sa.Text()),
            sa.Column("attempt_count", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column("delivered_at", sa.DateTime(timezone=True)),
            sa.CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_webhook_deliveries_tenant_id_nonempty"),
        ]),
    )

    for table_name, columns in missing_tables:
        if not _has_table(sa.inspect(op.get_bind()), table_name):
            op.create_table(table_name, *columns)

    inspector = sa.inspect(op.get_bind())
    if inspector.has_table("communication_sms_devices"):
        existing_indexes = {index["name"] for index in inspector.get_indexes("communication_sms_devices")}
        if "ix_communication_sms_device_tenant_enabled" not in existing_indexes:
            op.create_index(
                "ix_communication_sms_device_tenant_enabled",
                "communication_sms_devices",
                ["tenant_id", "enabled"],
            )
    if inspector.has_table("communication_conversations"):
        existing_indexes = {index["name"] for index in inspector.get_indexes("communication_conversations")}
        if "ix_communication_conversation_tenant_status" not in existing_indexes:
            op.create_index("ix_communication_conversation_tenant_status", "communication_conversations", ["tenant_id", "status", "updated_at"])
        if "ix_communication_conversation_assignee" not in existing_indexes:
            op.create_index("ix_communication_conversation_assignee", "communication_conversations", ["tenant_id", "assigned_agent_id", "status"])
    if inspector.has_table("communication_conversation_messages"):
        existing_indexes = {index["name"] for index in inspector.get_indexes("communication_conversation_messages")}
        if "ix_communication_conversation_message_tenant_conversation" not in existing_indexes:
            op.create_index(
                "ix_communication_conversation_message_tenant_conversation",
                "communication_conversation_messages",
                ["tenant_id", "conversation_id", "created_at"],
            )

    inspector = sa.inspect(op.get_bind())
    if inspector.has_table("communication_campaigns"):
        existing = {column["name"] for column in inspector.get_columns("communication_campaigns")}
        with op.batch_alter_table("communication_campaigns") as batch:
            if "rate_per_minute" not in existing:
                batch.add_column(sa.Column("rate_per_minute", sa.Integer()))
            if "processed_count" not in existing:
                batch.add_column(sa.Column("processed_count", sa.Integer(), nullable=False, server_default="0"))
            if "failed_count" not in existing:
                batch.add_column(sa.Column("failed_count", sa.Integer(), nullable=False, server_default="0"))
            if "paused_at" not in existing:
                batch.add_column(sa.Column("paused_at", sa.DateTime(timezone=True)))
            if "last_error" not in existing:
                batch.add_column(sa.Column("last_error", sa.Text()))


def downgrade() -> None:
    # Additive reconciliation: do not drop potentially pre-existing tables or
    # destroy data during a downgrade. Schema-owner approval is required before
    # any destructive removal.
    return
