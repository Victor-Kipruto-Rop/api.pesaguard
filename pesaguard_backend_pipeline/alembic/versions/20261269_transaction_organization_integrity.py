"""Scope immutable provider transactions and idempotency to organizations."""

from alembic import op
import sqlalchemy as sa


revision = "20261269_transaction_organization_integrity"
down_revision = "20261268_merge_lifecycle_heads"
branch_labels = None
depends_on = None


_TRANSACTION_SCOPE_CANDIDATES = """
WITH scope_candidates AS (
    SELECT t.id AS transaction_id, t.tenant_id, i.organization_id
    FROM transactions AS t
    JOIN mpesa_integrations AS i
      ON i.tenant_id = t.tenant_id
     AND (i.id = t.provider_account_id OR i.shortcode = t.provider_account_id)
    UNION
    SELECT t.id AS transaction_id, t.tenant_id, p.organization_id
    FROM transactions AS t
    JOIN payment_providers AS p
      ON p.tenant_id = t.tenant_id
     AND p.id = t.provider_account_id
    WHERE p.organization_id IS NOT NULL
    UNION
    SELECT t.id AS transaction_id, t.tenant_id, j.organization_id
    FROM transactions AS t
    JOIN lineage_records AS l
      ON l.tenant_id = t.tenant_id
     AND l.transaction_id = t.trans_id
     AND l.job_id IS NOT NULL
    JOIN import_jobs AS j
      ON j.tenant_id = l.tenant_id
     AND j.id = l.job_id
    WHERE j.organization_id IS NOT NULL
)
"""


def upgrade() -> None:
    with op.batch_alter_table("transactions") as batch:
        batch.add_column(sa.Column("organization_id", sa.String(length=128), nullable=True))

    with op.batch_alter_table("idempotency_records") as batch:
        batch.add_column(sa.Column("organization_id", sa.String(length=128), nullable=True))
        batch.add_column(sa.Column("provider_account_id", sa.String(), nullable=True))

    op.execute(sa.text(
        _TRANSACTION_SCOPE_CANDIDATES
        + """
        UPDATE transactions
        SET organization_id = (
            SELECT MIN(c.organization_id)
            FROM scope_candidates AS c
            WHERE c.transaction_id = transactions.id
              AND c.tenant_id = transactions.tenant_id
            HAVING COUNT(DISTINCT c.organization_id) = 1
        )
        """
    ))

    unresolved_transactions = op.get_bind().execute(sa.text(
        "SELECT COUNT(*) FROM transactions WHERE organization_id IS NULL"
    )).scalar_one()
    if unresolved_transactions:
        raise RuntimeError(
            "Transaction organization backfill is incomplete or ambiguous for "
            f"{unresolved_transactions} records; resolve their organization/source evidence before upgrading."
        )

    op.execute(sa.text("""
        UPDATE idempotency_records
        SET provider_account_id = (
                SELECT t.provider_account_id
                FROM transactions AS t
                WHERE t.tenant_id = idempotency_records.tenant_id
                  AND t.provider = idempotency_records.provider
                  AND t.provider_transaction_id = idempotency_records.provider_transaction_id
                ORDER BY t.created_at, t.id
                LIMIT 1
            ),
            organization_id = (
                SELECT t.organization_id
                FROM transactions AS t
                WHERE t.tenant_id = idempotency_records.tenant_id
                  AND t.provider = idempotency_records.provider
                  AND t.provider_transaction_id = idempotency_records.provider_transaction_id
                ORDER BY t.created_at, t.id
                LIMIT 1
            )
    """))
    partially_scoped_idempotency = op.get_bind().execute(sa.text(
        "SELECT COUNT(*) FROM idempotency_records "
        "WHERE (organization_id IS NULL AND provider_account_id IS NOT NULL) "
        "OR organization_id = '' OR provider_account_id = ''"
    )).scalar_one()
    if partially_scoped_idempotency:
        raise RuntimeError(
            "Idempotency organization/source backfill produced incomplete scope for "
            f"{partially_scoped_idempotency} records; resolve the matching transaction evidence before upgrading."
        )

    with op.batch_alter_table("transactions") as batch:
        batch.drop_constraint("uq_transaction_scope_trans_id", type_="unique")
        batch.drop_constraint("uq_transaction_provider_reference", type_="unique")
        batch.drop_constraint("uq_transaction_external_reference", type_="unique")
        batch.drop_index("ix_transaction_scope_trans_id")
        batch.alter_column("organization_id", existing_type=sa.String(length=128), nullable=False)
        batch.create_foreign_key(
            "fk_transactions_organization_tenant",
            "organizations",
            ["organization_id", "tenant_id"],
            ["id", "tenant_id"],
        )
        batch.create_check_constraint(
            "ck_transactions_organization_id_nonempty",
            "organization_id IS NOT NULL AND organization_id <> ''",
        )
        batch.create_check_constraint(
            "ck_transactions_provider_account_nonempty",
            "provider_account_id IS NOT NULL AND provider_account_id <> ''",
        )
        batch.create_unique_constraint(
            "uq_transaction_org_source_reference",
            [
                "tenant_id",
                "organization_id",
                "provider",
                "provider_account_id",
                "provider_transaction_id",
            ],
        )
        batch.create_index(
            "ix_transaction_scope_trans_id",
            ["tenant_id", "organization_id", "provider_account_id", "trans_id"],
        )

    with op.batch_alter_table("idempotency_records") as batch:
        batch.drop_constraint("uq_idempotency_request", type_="unique")
        batch.drop_constraint("uq_idempotency_provider_reference", type_="unique")
        batch.alter_column("organization_id", existing_type=sa.String(length=128), nullable=True)
        batch.alter_column("provider_account_id", existing_type=sa.String(), nullable=True)
        batch.create_foreign_key(
            "fk_idempotency_organization_tenant",
            "organizations",
            ["organization_id", "tenant_id"],
            ["id", "tenant_id"],
        )
        batch.create_check_constraint(
            "ck_idempotency_scope_valid",
            "(organization_id IS NULL AND provider_account_id IS NULL) OR "
            "(organization_id IS NOT NULL AND organization_id <> '' AND "
            "(provider_account_id IS NULL OR provider_account_id <> ''))",
        )
        batch.create_unique_constraint(
            "uq_idempotency_request",
            ["tenant_id", "organization_id", "provider", "provider_account_id", "idempotency_key"],
        )
        batch.create_unique_constraint(
            "uq_idempotency_provider_reference",
            ["tenant_id", "organization_id", "provider", "provider_account_id", "provider_transaction_id"],
        )

    dialect = op.get_bind().dialect.name
    op.execute(sa.text(
        "CREATE UNIQUE INDEX uq_idempotency_unscoped_request "
        "ON idempotency_records (tenant_id, provider, idempotency_key) "
        "WHERE organization_id IS NULL AND provider_account_id IS NULL"
    ))
    op.execute(sa.text(
        "CREATE UNIQUE INDEX uq_idempotency_unscoped_provider_reference "
        "ON idempotency_records (tenant_id, provider, provider_transaction_id) "
        "WHERE organization_id IS NULL AND provider_account_id IS NULL"
    ))
    op.execute(sa.text(
        "CREATE UNIQUE INDEX uq_idempotency_org_request "
        "ON idempotency_records (tenant_id, organization_id, provider, idempotency_key) "
        "WHERE organization_id IS NOT NULL AND provider_account_id IS NULL"
    ))
    op.execute(sa.text(
        "CREATE UNIQUE INDEX uq_idempotency_org_provider_reference "
        "ON idempotency_records (tenant_id, organization_id, provider, provider_transaction_id) "
        "WHERE organization_id IS NOT NULL AND provider_account_id IS NULL"
    ))
    if dialect == "sqlite":
        op.execute(sa.text("""
            CREATE TRIGGER trg_transactions_immutable_facts
            BEFORE UPDATE OF organization_id, provider_account_id, provider, trans_id,
                provider_transaction_id, idempotency_key, external_reference, trans_amount,
                currency, msisdn, business_short_code, trans_time, raw_payload
            ON transactions
            BEGIN
                SELECT RAISE(ABORT, 'transaction source facts are immutable');
            END
        """))
        op.execute(sa.text("""
            CREATE TRIGGER trg_transactions_prevent_delete
            BEFORE DELETE ON transactions
            BEGIN
                SELECT RAISE(ABORT, 'transaction records are non-destructible');
            END
        """))
        op.execute(sa.text("""
            CREATE TRIGGER trg_transactions_valid_status_transition
            BEFORE UPDATE OF status ON transactions
            WHEN NEW.status <> OLD.status AND NOT (
                (OLD.status = 'RECEIVED' AND NEW.status IN ('VALIDATED', 'FAILED', 'REJECTED')) OR
                (OLD.status = 'VALIDATED' AND NEW.status IN ('PROCESSING', 'FAILED')) OR
                (OLD.status = 'PROCESSING' AND NEW.status IN ('RECONCILING', 'FAILED')) OR
                (OLD.status = 'RECONCILING' AND NEW.status IN ('RECONCILED', 'FAILED')) OR
                (OLD.status = 'FAILED' AND NEW.status = 'PROCESSING')
            )
            BEGIN
                SELECT RAISE(ABORT, 'invalid transaction status transition');
            END
        """))
        op.execute(sa.text("""
            CREATE TRIGGER trg_transaction_events_append_only_update
            BEFORE UPDATE ON transaction_events
            BEGIN SELECT RAISE(ABORT, 'transaction history is append-only'); END
        """))
        op.execute(sa.text("""
            CREATE TRIGGER trg_transaction_events_append_only_delete
            BEFORE DELETE ON transaction_events
            BEGIN SELECT RAISE(ABORT, 'transaction history is append-only'); END
        """))
        op.execute(sa.text("""
            CREATE TRIGGER trg_audit_events_append_only_update
            BEFORE UPDATE ON audit_events
            BEGIN SELECT RAISE(ABORT, 'audit history is append-only'); END
        """))
        op.execute(sa.text("""
            CREATE TRIGGER trg_audit_events_append_only_delete
            BEFORE DELETE ON audit_events
            BEGIN SELECT RAISE(ABORT, 'audit history is append-only'); END
        """))
    elif dialect == "postgresql":
        op.execute(sa.text("""
            CREATE OR REPLACE FUNCTION pesaguard_reject_transaction_fact_mutation()
            RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF ROW(
                    OLD.organization_id, OLD.provider_account_id, OLD.provider,
                    OLD.trans_id, OLD.provider_transaction_id, OLD.idempotency_key,
                    OLD.external_reference, OLD.trans_amount, OLD.currency, OLD.msisdn,
                    OLD.business_short_code, OLD.trans_time, OLD.raw_payload
                ) IS DISTINCT FROM ROW(
                    NEW.organization_id, NEW.provider_account_id, NEW.provider,
                    NEW.trans_id, NEW.provider_transaction_id, NEW.idempotency_key,
                    NEW.external_reference, NEW.trans_amount, NEW.currency, NEW.msisdn,
                    NEW.business_short_code, NEW.trans_time, NEW.raw_payload
                ) THEN
                    RAISE EXCEPTION 'transaction source facts are immutable';
                END IF;
                RETURN NEW;
            END;
            $$
        """))
        op.execute(sa.text("""
            CREATE OR REPLACE FUNCTION pesaguard_reject_transaction_delete()
            RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                RAISE EXCEPTION 'transaction records are non-destructible';
            END;
            $$
        """))
        op.execute(sa.text("""
            CREATE TRIGGER trg_transactions_immutable_facts
            BEFORE UPDATE ON transactions FOR EACH ROW
            EXECUTE FUNCTION pesaguard_reject_transaction_fact_mutation()
        """))
        op.execute(sa.text("""
            CREATE TRIGGER trg_transactions_prevent_delete
            BEFORE DELETE ON transactions FOR EACH ROW
            EXECUTE FUNCTION pesaguard_reject_transaction_delete()
        """))
        op.execute(sa.text("""
            CREATE OR REPLACE FUNCTION pesaguard_validate_transaction_status_transition()
            RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF NEW.status IS DISTINCT FROM OLD.status AND NOT (
                    (OLD.status = 'RECEIVED' AND NEW.status IN ('VALIDATED', 'FAILED', 'REJECTED')) OR
                    (OLD.status = 'VALIDATED' AND NEW.status IN ('PROCESSING', 'FAILED')) OR
                    (OLD.status = 'PROCESSING' AND NEW.status IN ('RECONCILING', 'FAILED')) OR
                    (OLD.status = 'RECONCILING' AND NEW.status IN ('RECONCILED', 'FAILED')) OR
                    (OLD.status = 'FAILED' AND NEW.status = 'PROCESSING')
                ) THEN
                    RAISE EXCEPTION 'invalid transaction status transition';
                END IF;
                RETURN NEW;
            END;
            $$
        """))
        op.execute(sa.text("""
            CREATE TRIGGER trg_transactions_valid_status_transition
            BEFORE UPDATE OF status ON transactions FOR EACH ROW
            EXECUTE FUNCTION pesaguard_validate_transaction_status_transition()
        """))
        op.execute(sa.text("""
            CREATE OR REPLACE FUNCTION pesaguard_reject_transaction_history_mutation()
            RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                RAISE EXCEPTION 'transaction and audit history is append-only';
            END;
            $$
        """))
        for table_name, trigger_name in (
            ("transaction_events", "trg_transaction_events_append_only"),
            ("audit_events", "trg_audit_events_append_only"),
        ):
            op.execute(sa.text(f"""
                CREATE TRIGGER {trigger_name}
                BEFORE UPDATE OR DELETE ON {table_name} FOR EACH ROW
                EXECUTE FUNCTION pesaguard_reject_transaction_history_mutation()
            """))
    else:
        raise RuntimeError(f"Unsupported migration database dialect: {dialect}")


def downgrade() -> None:
    dialect = op.get_bind().dialect.name
    op.execute(sa.text("DROP INDEX uq_idempotency_unscoped_request"))
    op.execute(sa.text("DROP INDEX uq_idempotency_unscoped_provider_reference"))
    op.execute(sa.text("DROP INDEX uq_idempotency_org_request"))
    op.execute(sa.text("DROP INDEX uq_idempotency_org_provider_reference"))
    if dialect == "sqlite":
        op.execute(sa.text("DROP TRIGGER trg_transactions_immutable_facts"))
        op.execute(sa.text("DROP TRIGGER trg_transactions_prevent_delete"))
        for trigger in (
            "trg_transactions_valid_status_transition",
            "trg_transaction_events_append_only_update",
            "trg_transaction_events_append_only_delete",
            "trg_audit_events_append_only_update",
            "trg_audit_events_append_only_delete",
        ):
            op.execute(sa.text(f"DROP TRIGGER {trigger}"))
    elif dialect == "postgresql":
        op.execute(sa.text("DROP TRIGGER trg_transactions_immutable_facts ON transactions"))
        op.execute(sa.text("DROP TRIGGER trg_transactions_prevent_delete ON transactions"))
        op.execute(sa.text("DROP FUNCTION pesaguard_reject_transaction_fact_mutation()"))
        op.execute(sa.text("DROP FUNCTION pesaguard_reject_transaction_delete()"))
        op.execute(sa.text("DROP TRIGGER trg_transactions_valid_status_transition ON transactions"))
        op.execute(sa.text("DROP FUNCTION pesaguard_validate_transaction_status_transition()"))
        op.execute(sa.text("DROP TRIGGER trg_transaction_events_append_only ON transaction_events"))
        op.execute(sa.text("DROP TRIGGER trg_audit_events_append_only ON audit_events"))
        op.execute(sa.text("DROP FUNCTION pesaguard_reject_transaction_history_mutation()"))
    else:
        raise RuntimeError(f"Unsupported migration database dialect: {dialect}")

    with op.batch_alter_table("idempotency_records") as batch:
        batch.drop_constraint("uq_idempotency_request", type_="unique")
        batch.drop_constraint("uq_idempotency_provider_reference", type_="unique")
        batch.drop_constraint("ck_idempotency_scope_valid", type_="check")
        batch.drop_constraint("fk_idempotency_organization_tenant", type_="foreignkey")
        batch.create_unique_constraint("uq_idempotency_request", ["tenant_id", "provider", "idempotency_key"])
        batch.create_unique_constraint(
            "uq_idempotency_provider_reference",
            ["tenant_id", "provider", "provider_transaction_id"],
        )
        batch.drop_column("provider_account_id")
        batch.drop_column("organization_id")

    with op.batch_alter_table("transactions") as batch:
        batch.drop_index("ix_transaction_scope_trans_id")
        batch.drop_constraint("uq_transaction_org_source_reference", type_="unique")
        batch.drop_constraint("fk_transactions_organization_tenant", type_="foreignkey")
        batch.drop_constraint("ck_transactions_organization_id_nonempty", type_="check")
        batch.drop_constraint("ck_transactions_provider_account_nonempty", type_="check")
        batch.drop_column("organization_id")
        batch.create_unique_constraint(
            "uq_transaction_scope_trans_id",
            ["tenant_id", "provider_account_id", "trans_id"],
        )
        batch.create_unique_constraint(
            "uq_transaction_provider_reference",
            ["tenant_id", "provider", "provider_transaction_id"],
        )
        batch.create_unique_constraint(
            "uq_transaction_external_reference",
            ["tenant_id", "provider", "external_reference"],
        )
        batch.create_index("ix_transaction_scope_trans_id", ["tenant_id", "provider_account_id", "trans_id"])
