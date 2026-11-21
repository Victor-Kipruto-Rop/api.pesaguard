"""Add tenant-scoped M-Pesa service, callback, and verification state."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

from alembic import context, op
import sqlalchemy as sa


revision = "20261205_mpesa_service_management"
down_revision = "20261204_onboarding_workspace_persistence"
branch_labels = None
depends_on = None


def _json_value(value):
    if isinstance(value, str):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return {}
    return value if isinstance(value, dict) else {}


def upgrade() -> None:
    op.create_table(
        "mpesa_integrations",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("organization_id", sa.String(length=128), nullable=True),
        sa.Column("provider_id", sa.String(length=128), nullable=False),
        sa.Column("account_type", sa.String(length=24), nullable=False),
        sa.Column("environment", sa.String(length=16), nullable=False),
        sa.Column("shortcode", sa.String(length=7), nullable=False),
        sa.Column("business_name", sa.String(length=128), nullable=False),
        sa.Column("business_profile", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("credential_version", sa.Integer(), nullable=False),
        sa.Column("created_by", sa.String(length=128), nullable=True),
        sa.Column("updated_by", sa.String(length=128), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["provider_id"], ["payment_providers.id"],
            name="fk_mpesa_integration_provider", ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "provider_id", name="uq_mpesa_integration_provider"),
        sa.UniqueConstraint(
            "tenant_id", "account_type", "environment", "shortcode",
            name="uq_mpesa_integration_account_environment",
        ),
        sa.CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_mpesa_integrations_tenant_nonempty"),
        sa.CheckConstraint("environment IN ('sandbox', 'production')", name="ck_mpesa_integrations_environment"),
        sa.CheckConstraint("account_type IN ('PAYBILL', 'BUY_GOODS')", name="ck_mpesa_integrations_account_type"),
    )
    op.create_index(
        "ix_mpesa_integrations_tenant_environment",
        "mpesa_integrations",
        ["tenant_id", "environment"],
    )

    op.create_table(
        "mpesa_service_configurations",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("integration_id", sa.String(length=64), nullable=False),
        sa.Column("service_code", sa.String(length=24), nullable=False),
        sa.Column("requirement_status", sa.String(length=32), nullable=False),
        sa.Column("configuration_status", sa.String(length=32), nullable=False),
        sa.Column("authorization_status", sa.String(length=32), nullable=False),
        sa.Column("verification_status", sa.String(length=32), nullable=False),
        sa.Column("operational_status", sa.String(length=32), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("detection_reason", sa.Text(), nullable=False),
        sa.Column("service_configuration", sa.JSON(), nullable=False),
        sa.Column("callback_status", sa.String(length=32), nullable=False),
        sa.Column("last_verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_callback_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["integration_id"], ["mpesa_integrations.id"],
            name="fk_mpesa_service_integration", ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "integration_id", "service_code", name="uq_mpesa_service_integration_code"),
        sa.CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_mpesa_services_tenant_nonempty"),
        sa.CheckConstraint(
            "service_code IN ('C2B', 'STK_PUSH', 'B2C', 'B2B', 'REVERSAL')",
            name="ck_mpesa_services_code",
        ),
    )
    op.create_index(
        "ix_mpesa_services_tenant_status",
        "mpesa_service_configurations",
        ["tenant_id", "requirement_status", "operational_status"],
    )

    op.create_table(
        "mpesa_callback_endpoints",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("integration_id", sa.String(length=64), nullable=False),
        sa.Column("service_code", sa.String(length=24), nullable=False),
        sa.Column("callback_type", sa.String(length=32), nullable=False),
        sa.Column("callback_url", sa.String(length=2048), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("last_received_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error_code", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["integration_id"], ["mpesa_integrations.id"],
            name="fk_mpesa_callback_integration", ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "tenant_id", "integration_id", "service_code", "callback_type",
            name="uq_mpesa_callback_endpoint",
        ),
        sa.CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_mpesa_callbacks_tenant_nonempty"),
    )
    op.create_index(
        "ix_mpesa_callbacks_tenant_status",
        "mpesa_callback_endpoints",
        ["tenant_id", "status"],
    )

    op.create_table(
        "mpesa_verification_logs",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("integration_id", sa.String(length=64), nullable=False),
        sa.Column("service_code", sa.String(length=24), nullable=False),
        sa.Column("verification_type", sa.String(length=48), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("safe_error_code", sa.String(length=64), nullable=True),
        sa.Column("evidence", sa.JSON(), nullable=False),
        sa.Column("requested_by", sa.String(length=128), nullable=True),
        sa.Column("queue_job_id", sa.String(length=128), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["integration_id"], ["mpesa_integrations.id"],
            name="fk_mpesa_verification_integration", ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_mpesa_verifications_tenant_nonempty"),
    )
    op.create_index(
        "ix_mpesa_verifications_tenant_created",
        "mpesa_verification_logs",
        ["tenant_id", "created_at"],
    )
    op.create_index(
        "ix_mpesa_verifications_integration_service",
        "mpesa_verification_logs",
        ["tenant_id", "integration_id", "service_code"],
    )

    if context.is_offline_mode():
        return

    connection = op.get_bind()
    providers = connection.execute(sa.text(
        "SELECT id, tenant_id, account_configuration, api_configuration, "
        "connection_status, created_at, updated_at "
        "FROM payment_providers WHERE provider_type = 'mpesa'"
    )).mappings()
    now = datetime.now(timezone.utc)
    integrations_table = sa.table(
        "mpesa_integrations",
        sa.column("id", sa.String(length=64)),
        sa.column("tenant_id", sa.String(length=128)),
        sa.column("organization_id", sa.String(length=128)),
        sa.column("provider_id", sa.String(length=128)),
        sa.column("account_type", sa.String(length=24)),
        sa.column("environment", sa.String(length=16)),
        sa.column("shortcode", sa.String(length=7)),
        sa.column("business_name", sa.String(length=128)),
        sa.column("business_profile", sa.JSON()),
        sa.column("status", sa.String(length=32)),
        sa.column("credential_version", sa.Integer()),
        sa.column("created_by", sa.String(length=128)),
        sa.column("updated_by", sa.String(length=128)),
        sa.column("created_at", sa.DateTime(timezone=True)),
        sa.column("updated_at", sa.DateTime(timezone=True)),
    )
    for provider in providers:
        account = _json_value(provider["account_configuration"])
        api = _json_value(provider["api_configuration"])
        shortcode = str(account.get("shortcode") or "").strip()
        if not shortcode.isascii() or not shortcode.isdigit() or not 5 <= len(shortcode) <= 7:
            continue
        account_type = str(account.get("account_type") or "PAYBILL")
        if account_type not in {"PAYBILL", "BUY_GOODS"}:
            account_type = "PAYBILL"
        environment = str(api.get("environment") or "sandbox")
        if environment not in {"sandbox", "production"}:
            environment = "sandbox"
        integration_id = "mpesa_int_" + hashlib.sha256(
            str(provider["id"]).encode("utf-8")
        ).hexdigest()[:24]
        if connection.execute(
            sa.select(integrations_table.c.id).where(
                integrations_table.c.provider_id == provider["id"]
            )
        ).first():
            continue
        organization_id = connection.execute(
            sa.text(
                "SELECT id FROM organizations WHERE tenant_id = :tenant_id "
                "ORDER BY created_at ASC, id ASC LIMIT 1"
            ),
            {"tenant_id": provider["tenant_id"]},
        ).scalar_one_or_none()
        connection.execute(
            sa.insert(integrations_table),
            [{
                "id": integration_id,
                "tenant_id": provider["tenant_id"],
                "organization_id": organization_id,
                "provider_id": provider["id"],
                "account_type": account_type,
                "environment": environment,
                "shortcode": shortcode,
                "business_name": str(account.get("business_identifier_name") or "")[:128],
                "business_profile": {},
                "status": str(provider["connection_status"] or "unknown"),
                "credential_version": 1,
                "created_by": None,
                "updated_by": None,
                "created_at": now,
                "updated_at": now,
            }],
        )


def downgrade() -> None:
    op.drop_index("ix_mpesa_verifications_integration_service", table_name="mpesa_verification_logs")
    op.drop_index("ix_mpesa_verifications_tenant_created", table_name="mpesa_verification_logs")
    op.drop_table("mpesa_verification_logs")
    op.drop_index("ix_mpesa_callbacks_tenant_status", table_name="mpesa_callback_endpoints")
    op.drop_table("mpesa_callback_endpoints")
    op.drop_index("ix_mpesa_services_tenant_status", table_name="mpesa_service_configurations")
    op.drop_table("mpesa_service_configurations")
    op.drop_index("ix_mpesa_integrations_tenant_environment", table_name="mpesa_integrations")
    op.drop_table("mpesa_integrations")
