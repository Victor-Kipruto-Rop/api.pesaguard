"""Bind M-Pesa records to organizations and persist STK callback correlation."""

from alembic import op
import sqlalchemy as sa


revision = "20261206_mpesa_organization_stk_correlation"
down_revision = "20261205_mpesa_service_management"
branch_labels = None
depends_on = None


def _batch(table_name: str):
    return op.batch_alter_table(
        table_name,
        recreate="always" if op.get_bind().dialect.name == "sqlite" else "auto",
    )


def upgrade() -> None:
    with _batch("organizations") as batch:
        batch.create_unique_constraint("uq_organizations_id_tenant", ["id", "tenant_id"])

    with _batch("payment_providers") as batch:
        batch.add_column(sa.Column("organization_id", sa.String(length=128), nullable=True))

    bind = op.get_bind()
    bind.execute(sa.text(
        "UPDATE payment_providers SET organization_id = ("
        "SELECT i.organization_id FROM mpesa_integrations i "
        "WHERE i.provider_id = payment_providers.id AND i.organization_id IS NOT NULL "
        "ORDER BY i.created_at ASC LIMIT 1) "
        "WHERE provider_type = 'mpesa' AND organization_id IS NULL"
    ))
    bind.execute(sa.text(
        "UPDATE payment_providers SET organization_id = ("
        "SELECT o.id FROM organizations o "
        "WHERE o.tenant_id = payment_providers.tenant_id "
        "ORDER BY o.created_at ASC, o.id ASC LIMIT 1) "
        "WHERE provider_type = 'mpesa' AND organization_id IS NULL"
    ))
    bind.execute(sa.text(
        "UPDATE mpesa_integrations SET organization_id = ("
        "SELECT p.organization_id FROM payment_providers p "
        "WHERE p.id = mpesa_integrations.provider_id AND p.tenant_id = mpesa_integrations.tenant_id) "
        "WHERE organization_id IS NULL"
    ))
    unscoped_provider_count = bind.execute(sa.text(
        "SELECT COUNT(*) FROM payment_providers "
        "WHERE provider_type = 'mpesa' AND organization_id IS NULL"
    )).scalar_one()
    unscoped_integration_count = bind.execute(sa.text(
        "SELECT COUNT(*) FROM mpesa_integrations WHERE organization_id IS NULL"
    )).scalar_one()
    if unscoped_provider_count or unscoped_integration_count:
        raise RuntimeError(
            "M-Pesa organization backfill is incomplete; associate each legacy integration "
            "with an organization before applying this migration."
        )

    with _batch("mpesa_integrations") as batch:
        batch.alter_column(
            "organization_id",
            existing_type=sa.String(length=128),
            nullable=False,
        )

    for table_name in (
        "mpesa_service_configurations",
        "mpesa_callback_endpoints",
        "mpesa_verification_logs",
    ):
        with _batch(table_name) as batch:
            batch.add_column(sa.Column("organization_id", sa.String(length=128), nullable=True))
        bind.execute(sa.text(
            f"UPDATE {table_name} SET organization_id = ("
            "SELECT i.organization_id FROM mpesa_integrations i "
            f"WHERE i.id = {table_name}.integration_id AND i.tenant_id = {table_name}.tenant_id)"
        ))
        unscoped_count = bind.execute(sa.text(
            f"SELECT COUNT(*) FROM {table_name} WHERE organization_id IS NULL"
        )).scalar_one()
        if unscoped_count:
            raise RuntimeError(
                f"M-Pesa organization backfill is incomplete for {table_name}."
            )
        with _batch(table_name) as batch:
            batch.alter_column(
                "organization_id",
                existing_type=sa.String(length=128),
                nullable=False,
            )

    with _batch("payment_providers") as batch:
        batch.create_unique_constraint(
            "uq_payment_providers_id_org_tenant",
            ["id", "organization_id", "tenant_id"],
        )
        batch.create_foreign_key(
            "fk_payment_providers_organization_tenant",
            "organizations",
            ["organization_id", "tenant_id"],
            ["id", "tenant_id"],
        )
        batch.create_check_constraint(
            "ck_mpesa_provider_organization_required",
            "provider_type <> 'mpesa' OR organization_id IS NOT NULL",
        )
    op.create_index(
        "ix_payment_providers_org_type_tenant",
        "payment_providers",
        ["organization_id", "provider_type", "tenant_id"],
    )

    with _batch("mpesa_integrations") as batch:
        batch.create_unique_constraint(
            "uq_mpesa_integration_org_environment_channel",
            ["organization_id", "environment", "account_type"],
        )
        batch.create_unique_constraint(
            "uq_mpesa_integration_id_org_tenant",
            ["id", "organization_id", "tenant_id"],
        )
        batch.create_foreign_key(
            "fk_mpesa_integration_provider_scope",
            "payment_providers",
            ["provider_id", "organization_id", "tenant_id"],
            ["id", "organization_id", "tenant_id"],
            ondelete="CASCADE",
        )
        batch.create_foreign_key(
            "fk_mpesa_integration_organization_tenant",
            "organizations",
            ["organization_id", "tenant_id"],
            ["id", "tenant_id"],
        )
    op.create_index(
        "ix_mpesa_integrations_org_environment",
        "mpesa_integrations",
        ["organization_id", "environment"],
    )

    for table_name, old_unique, new_unique, org_fk, integration_fk in (
        (
            "mpesa_service_configurations",
            "uq_mpesa_service_integration_code",
            "uq_mpesa_service_org_integration_code",
            "fk_mpesa_service_organization_tenant",
            "fk_mpesa_service_integration_scope",
        ),
        (
            "mpesa_callback_endpoints",
            "uq_mpesa_callback_endpoint",
            "uq_mpesa_callback_org_integration_endpoint",
            "fk_mpesa_callback_organization_tenant",
            "fk_mpesa_callback_integration_scope",
        ),
        (
            "mpesa_verification_logs",
            None,
            None,
            "fk_mpesa_verification_organization_tenant",
            "fk_mpesa_verification_integration_scope",
        ),
    ):
        with _batch(table_name) as batch:
            if old_unique:
                batch.drop_constraint(old_unique, type_="unique")
                if table_name == "mpesa_service_configurations":
                    columns = ["organization_id", "integration_id", "service_code"]
                else:
                    columns = [
                        "organization_id", "integration_id", "service_code", "callback_type",
                    ]
                batch.create_unique_constraint(new_unique, columns)
            batch.create_foreign_key(
                org_fk,
                "organizations",
                ["organization_id", "tenant_id"],
                ["id", "tenant_id"],
            )
            batch.create_foreign_key(
                integration_fk,
                "mpesa_integrations",
                ["integration_id", "organization_id", "tenant_id"],
                ["id", "organization_id", "tenant_id"],
                ondelete="CASCADE",
            )
    op.create_index(
        "ix_mpesa_services_org_status",
        "mpesa_service_configurations",
        ["organization_id", "requirement_status", "operational_status"],
    )
    op.create_index(
        "ix_mpesa_callbacks_org_status",
        "mpesa_callback_endpoints",
        ["organization_id", "status"],
    )
    op.create_index(
        "ix_mpesa_verifications_org_created",
        "mpesa_verification_logs",
        ["organization_id", "created_at"],
    )

    op.create_table(
        "mpesa_stk_correlations",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("organization_id", sa.String(length=128), nullable=False),
        sa.Column("integration_id", sa.String(length=64), nullable=False),
        sa.Column("environment", sa.String(length=16), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("merchant_request_id", sa.String(length=128), nullable=True),
        sa.Column("checkout_request_id", sa.String(length=128), nullable=True),
        sa.Column("callback_token_digest", sa.String(length=64), nullable=False),
        sa.Column("callback_payload_digest", sa.String(length=64), nullable=True),
        sa.Column("amount", sa.Numeric(18, 2), nullable=False),
        sa.Column("phone_digest", sa.String(length=64), nullable=False),
        sa.Column("state", sa.String(length=24), nullable=False, server_default="DISPATCHING"),
        sa.Column("result_code", sa.Integer(), nullable=True),
        sa.Column("receipt_number", sa.String(length=64), nullable=True),
        sa.Column("transaction_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ingestion_idempotency_key", sa.String(length=128), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("callback_received_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["integration_id", "organization_id", "tenant_id"],
            [
                "mpesa_integrations.id",
                "mpesa_integrations.organization_id",
                "mpesa_integrations.tenant_id",
            ],
            name="fk_mpesa_stk_integration_scope",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "organization_id", "integration_id", "idempotency_key",
            name="uq_mpesa_stk_org_integration_idempotency",
        ),
        sa.UniqueConstraint(
            "organization_id", "environment", "merchant_request_id",
            name="uq_mpesa_stk_org_environment_merchant",
        ),
        sa.UniqueConstraint(
            "organization_id", "environment", "checkout_request_id",
            name="uq_mpesa_stk_org_environment_checkout",
        ),
        sa.CheckConstraint(
            "environment IN ('sandbox', 'production')",
            name="ck_mpesa_stk_environment",
        ),
        sa.CheckConstraint(
            "state IN ('DISPATCHING', 'PENDING', 'SUCCEEDED', 'FAILED', 'DISPATCH_FAILED')",
            name="ck_mpesa_stk_state",
        ),
        sa.CheckConstraint("amount > 0", name="ck_mpesa_stk_amount_positive"),
        sa.CheckConstraint(
            "result_code IS NULL OR result_code >= 0",
            name="ck_mpesa_stk_result_code_nonnegative",
        ),
        sa.CheckConstraint(
            "length(trim(idempotency_key)) > 0",
            name="ck_mpesa_stk_idempotency_nonempty",
        ),
    )
    op.create_index(
        "ix_mpesa_stk_callback_lookup",
        "mpesa_stk_correlations",
        ["environment", "merchant_request_id", "checkout_request_id"],
    )


def downgrade() -> None:
    op.drop_index("ix_mpesa_verifications_org_created", table_name="mpesa_verification_logs")
    op.drop_index("ix_mpesa_callbacks_org_status", table_name="mpesa_callback_endpoints")
    op.drop_index("ix_mpesa_services_org_status", table_name="mpesa_service_configurations")
    op.drop_index("ix_mpesa_integrations_org_environment", table_name="mpesa_integrations")
    op.drop_index("ix_payment_providers_org_type_tenant", table_name="payment_providers")
    op.drop_index("ix_mpesa_stk_callback_lookup", table_name="mpesa_stk_correlations")
    op.drop_table("mpesa_stk_correlations")

    for table_name, org_fk, integration_fk, unique_name in (
        (
            "mpesa_verification_logs",
            "fk_mpesa_verification_organization_tenant",
            "fk_mpesa_verification_integration_scope",
            None,
        ),
        (
            "mpesa_callback_endpoints",
            "fk_mpesa_callback_organization_tenant",
            "fk_mpesa_callback_integration_scope",
            "uq_mpesa_callback_org_integration_endpoint",
        ),
        (
            "mpesa_service_configurations",
            "fk_mpesa_service_organization_tenant",
            "fk_mpesa_service_integration_scope",
            "uq_mpesa_service_org_integration_code",
        ),
    ):
        with _batch(table_name) as batch:
            batch.drop_constraint(org_fk, type_="foreignkey")
            batch.drop_constraint(integration_fk, type_="foreignkey")
            if unique_name:
                batch.drop_constraint(unique_name, type_="unique")
                if table_name == "mpesa_callback_endpoints":
                    batch.create_unique_constraint(
                        "uq_mpesa_callback_endpoint",
                        ["tenant_id", "integration_id", "service_code", "callback_type"],
                    )
                else:
                    batch.create_unique_constraint(
                        "uq_mpesa_service_integration_code",
                        ["tenant_id", "integration_id", "service_code"],
                    )
            batch.drop_column("organization_id")

    with _batch("mpesa_integrations") as batch:
        batch.drop_constraint("fk_mpesa_integration_provider_scope", type_="foreignkey")
        batch.drop_constraint("fk_mpesa_integration_organization_tenant", type_="foreignkey")
        batch.drop_constraint("uq_mpesa_integration_org_environment_channel", type_="unique")
        batch.drop_constraint("uq_mpesa_integration_id_org_tenant", type_="unique")
        batch.alter_column(
            "organization_id",
            existing_type=sa.String(length=128),
            nullable=True,
        )

    with _batch("payment_providers") as batch:
        batch.drop_constraint("ck_mpesa_provider_organization_required", type_="check")
        batch.drop_constraint("fk_payment_providers_organization_tenant", type_="foreignkey")
        batch.drop_constraint("uq_payment_providers_id_org_tenant", type_="unique")
        batch.drop_column("organization_id")

    with _batch("organizations") as batch:
        batch.drop_constraint("uq_organizations_id_tenant", type_="unique")
