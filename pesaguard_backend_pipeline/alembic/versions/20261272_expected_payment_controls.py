"""Add organization-owned expected payments and evidence allocations."""

from alembic import op
import sqlalchemy as sa


revision = "20261272_expected_payment_controls"
down_revision = "20261271_merge_import_and_reconciliation_heads"
branch_labels = None
depends_on = None


def upgrade() -> None:
    dialect = op.get_bind().dialect.name
    expected_date_expression = (
        "date(expected_at, '+3 hours')"
        if dialect == "sqlite"
        else "CAST(expected_at AT TIME ZONE 'Africa/Nairobi' AS DATE)"
    )
    with op.batch_alter_table("expected_ledger_entries") as batch:
        batch.add_column(sa.Column("organization_id", sa.String(length=128), nullable=True))
        batch.add_column(sa.Column("expected_reference_normalized", sa.String(length=128), nullable=True))
        batch.add_column(sa.Column("due_at", sa.Date(), nullable=True))
        batch.add_column(sa.Column("customer_name", sa.String(length=200), nullable=True))
        batch.add_column(sa.Column("customer_account_id", sa.String(length=128), nullable=True))
        batch.add_column(sa.Column("description", sa.String(length=500), nullable=True))
        batch.add_column(sa.Column("internal_notes", sa.Text(), nullable=True))
        batch.add_column(sa.Column("expected_account_reference", sa.String(length=128), nullable=True))
        batch.add_column(sa.Column("expected_bill_reference", sa.String(length=128), nullable=True))
        batch.add_column(sa.Column("expected_transaction_reference", sa.String(length=128), nullable=True))
        batch.add_column(
            sa.Column("source_type", sa.String(length=16), nullable=False, server_default="import")
        )
        batch.add_column(sa.Column("source_reference", sa.String(length=255), nullable=True))
        batch.add_column(sa.Column("cancelled_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("cancel_reason", sa.String(length=500), nullable=True))
        batch.add_column(sa.Column("version", sa.Integer(), nullable=False, server_default="1"))
        batch.add_column(
            sa.Column(
                "updated_at",
                sa.DateTime(timezone=True),
                nullable=False,
                server_default=sa.text("CURRENT_TIMESTAMP"),
            )
        )

    op.execute(sa.text(f"""
        UPDATE expected_ledger_entries
        SET organization_id = (
            SELECT COALESCE(
                j.organization_id,
                (
                    SELECT MIN(m.organization_id)
                    FROM organization_memberships AS m
                    WHERE m.tenant_id = j.tenant_id
                      AND m.user_id = j.uploader_user_id
                      AND m.active IS TRUE
                    GROUP BY m.tenant_id, m.user_id
                    HAVING COUNT(DISTINCT m.organization_id) = 1
                )
            )
            FROM import_jobs AS j
            WHERE j.id = expected_ledger_entries.import_id
              AND j.tenant_id = expected_ledger_entries.tenant_id
        ),
        expected_reference_normalized = upper(trim(expected_reference)),
        due_at = {expected_date_expression},
        source_reference = import_id
    """))
    unresolved = op.get_bind().execute(sa.text(
        "SELECT COUNT(*) FROM expected_ledger_entries "
        "WHERE organization_id IS NULL OR expected_reference_normalized IS NULL OR due_at IS NULL"
    )).scalar_one()
    if unresolved:
        raise RuntimeError(
            "Expected-payment organization/reference backfill is incomplete for "
            f"{unresolved} records; resolve organization evidence before upgrading."
        )

    duplicates = op.get_bind().execute(sa.text("""
        SELECT COUNT(*) FROM (
            SELECT organization_id, expected_reference_normalized
            FROM expected_ledger_entries
            GROUP BY organization_id, expected_reference_normalized
            HAVING COUNT(*) > 1
        ) AS duplicate_references
    """)).scalar_one()
    if duplicates:
        raise RuntimeError(
            "Expected-payment reference uniqueness cannot be enabled: "
            f"{duplicates} duplicate organization/reference groups exist. "
            "Resolve duplicate obligations before upgrading."
        )

    with op.batch_alter_table("expected_ledger_entries") as batch:
        batch.alter_column("organization_id", existing_type=sa.String(length=128), nullable=False)
        batch.alter_column(
            "expected_reference_normalized",
            existing_type=sa.String(length=128),
            nullable=False,
        )
        batch.alter_column("due_at", existing_type=sa.Date(), nullable=False)
        batch.alter_column(
            "import_id",
            existing_type=sa.String(),
            nullable=True,
        )
        batch.alter_column(
            "payer_phone",
            existing_type=sa.String(length=16),
            nullable=True,
        )
        batch.create_foreign_key(
            "fk_expected_payment_organization_tenant",
            "organizations",
            ["organization_id", "tenant_id"],
            ["id", "tenant_id"],
        )
        batch.create_unique_constraint(
            "uq_expected_payment_org_tenant_id",
            ["tenant_id", "organization_id", "id"],
        )
        batch.create_unique_constraint(
            "uq_expected_payment_org_reference",
            ["organization_id", "expected_reference_normalized"],
        )
        batch.create_check_constraint(
            "ck_expected_payment_source_type",
            "source_type IN ('manual', 'import')",
        )
        batch.create_check_constraint(
            "ck_expected_payment_version_positive",
            "version >= 1",
        )
        batch.create_index(
            "ix_expected_payment_org_due",
            ["tenant_id", "organization_id", "due_at"],
        )

    with op.batch_alter_table("transactions") as batch:
        batch.create_unique_constraint(
            "uq_transaction_org_tenant_id",
            ["tenant_id", "organization_id", "id"],
        )

    op.create_table(
        "expected_payment_allocations",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("organization_id", sa.String(length=128), nullable=False),
        sa.Column("expected_payment_id", sa.String(length=64), nullable=False),
        sa.Column("transaction_id", sa.String(), nullable=False),
        sa.Column("transaction_reference", sa.String(length=255), nullable=False),
        sa.Column("allocated_amount", sa.Numeric(precision=18, scale=2), nullable=False),
        sa.Column("currency", sa.String(length=3), nullable=False),
        sa.Column("created_by", sa.String(length=128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("allocated_amount > 0", name="ck_expected_payment_allocation_amount_positive"),
        sa.CheckConstraint(
            "length(currency) = 3 AND currency = upper(currency)",
            name="ck_expected_payment_allocation_currency",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "organization_id", "expected_payment_id"],
            [
                "expected_ledger_entries.tenant_id",
                "expected_ledger_entries.organization_id",
                "expected_ledger_entries.id",
            ],
            ondelete="RESTRICT",
            name="fk_expected_payment_allocation_payment_scope",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "organization_id", "transaction_id"],
            ["transactions.tenant_id", "transactions.organization_id", "transactions.id"],
            ondelete="RESTRICT",
            name="fk_expected_payment_allocation_transaction_scope",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "tenant_id",
            "transaction_id",
            name="uq_expected_payment_allocation_transaction",
        ),
    )
    op.create_index(
        "ix_expected_payment_allocation_payment",
        "expected_payment_allocations",
        ["tenant_id", "organization_id", "expected_payment_id", "created_at"],
    )

    op.create_table(
        "expected_payment_changes",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("organization_id", sa.String(length=128), nullable=False),
        sa.Column("expected_payment_id", sa.String(length=64), nullable=False),
        sa.Column("actor_id", sa.String(length=128), nullable=False),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("reason", sa.String(length=500), nullable=True),
        sa.Column("previous_values", sa.JSON(), nullable=True),
        sa.Column("new_values", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "action IN ('created', 'updated', 'cancelled', 'reopened', 'allocation_recorded')",
            name="ck_expected_payment_change_action",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "organization_id", "expected_payment_id"],
            [
                "expected_ledger_entries.tenant_id",
                "expected_ledger_entries.organization_id",
                "expected_ledger_entries.id",
            ],
            ondelete="RESTRICT",
            name="fk_expected_payment_change_payment_scope",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_expected_payment_change_history",
        "expected_payment_changes",
        ["tenant_id", "organization_id", "expected_payment_id", "created_at"],
    )

    if dialect == "sqlite":
        op.execute(sa.text("""
            CREATE TRIGGER trg_expected_payment_allocations_append_only_update
            BEFORE UPDATE ON expected_payment_allocations
            BEGIN SELECT RAISE(ABORT, 'expected payment allocations are immutable'); END
        """))
        op.execute(sa.text("""
            CREATE TRIGGER trg_expected_payment_allocations_append_only_delete
            BEFORE DELETE ON expected_payment_allocations
            BEGIN SELECT RAISE(ABORT, 'expected payment allocations are immutable'); END
        """))
        for operation, action in (("UPDATE", "update"), ("DELETE", "delete")):
            op.execute(sa.text(f"""
                CREATE TRIGGER trg_expected_payment_changes_append_only_{action}
                BEFORE {operation} ON expected_payment_changes
                BEGIN SELECT RAISE(ABORT, 'expected payment history is append-only'); END
            """))
    elif dialect == "postgresql":
        op.execute(sa.text("""
            CREATE OR REPLACE FUNCTION pesaguard_reject_expected_payment_history_mutation()
            RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                RAISE EXCEPTION 'expected payment allocations and history are immutable';
            END;
            $$
        """))
        for table_name, trigger_name in (
            ("expected_payment_allocations", "trg_expected_payment_allocations_append_only"),
            ("expected_payment_changes", "trg_expected_payment_changes_append_only"),
        ):
            op.execute(sa.text(f"""
                CREATE TRIGGER {trigger_name}
                BEFORE UPDATE OR DELETE ON {table_name} FOR EACH ROW
                EXECUTE FUNCTION pesaguard_reject_expected_payment_history_mutation()
            """))
    else:
        raise RuntimeError(f"Unsupported migration database dialect: {dialect}")


def downgrade() -> None:
    dialect = op.get_bind().dialect.name
    if dialect == "sqlite":
        for trigger in (
            "trg_expected_payment_allocations_append_only_update",
            "trg_expected_payment_allocations_append_only_delete",
            "trg_expected_payment_changes_append_only_update",
            "trg_expected_payment_changes_append_only_delete",
        ):
            op.execute(sa.text(f"DROP TRIGGER {trigger}"))
    elif dialect == "postgresql":
        op.execute(sa.text(
            "DROP TRIGGER trg_expected_payment_allocations_append_only "
            "ON expected_payment_allocations"
        ))
        op.execute(sa.text(
            "DROP TRIGGER trg_expected_payment_changes_append_only "
            "ON expected_payment_changes"
        ))
        op.execute(sa.text(
            "DROP FUNCTION pesaguard_reject_expected_payment_history_mutation()"
        ))
    op.drop_index("ix_expected_payment_change_history", table_name="expected_payment_changes")
    op.drop_table("expected_payment_changes")
    op.drop_index("ix_expected_payment_allocation_payment", table_name="expected_payment_allocations")
    op.drop_table("expected_payment_allocations")
    with op.batch_alter_table("transactions") as batch:
        batch.drop_constraint("uq_transaction_org_tenant_id", type_="unique")
    with op.batch_alter_table("expected_ledger_entries") as batch:
        batch.drop_index("ix_expected_payment_org_due")
        batch.drop_constraint("uq_expected_payment_org_reference", type_="unique")
        batch.drop_constraint("uq_expected_payment_org_tenant_id", type_="unique")
        batch.drop_constraint("fk_expected_payment_organization_tenant", type_="foreignkey")
        batch.drop_constraint("ck_expected_payment_source_type", type_="check")
        batch.drop_constraint("ck_expected_payment_version_positive", type_="check")
        batch.drop_column("updated_at")
        batch.drop_column("version")
        batch.drop_column("cancel_reason")
        batch.drop_column("cancelled_at")
        batch.drop_column("source_reference")
        batch.drop_column("source_type")
        batch.drop_column("expected_transaction_reference")
        batch.drop_column("expected_bill_reference")
        batch.drop_column("expected_account_reference")
        batch.drop_column("internal_notes")
        batch.drop_column("description")
        batch.drop_column("customer_account_id")
        batch.drop_column("customer_name")
        batch.drop_column("due_at")
        batch.drop_column("expected_reference_normalized")
        batch.drop_column("organization_id")
        batch.alter_column("payer_phone", existing_type=sa.String(length=16), nullable=False)
        batch.alter_column("import_id", existing_type=sa.String(), nullable=False)
