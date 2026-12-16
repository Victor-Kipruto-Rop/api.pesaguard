"""Tie reconciliation evidence to the immutable source transaction."""

from alembic import op
import sqlalchemy as sa


revision = "20261280_reconciliation_transaction_records"
down_revision = "20261279_risk_rule_execution_and_simulations"
branch_labels = None
depends_on = None

_RUN_REFERENCE = "uq_reconciliation_matches_run_transaction"
_GLOBAL_REFERENCE = "uq_reconciliation_matches_global_transaction"
_RUN_RECORD = "uq_reconciliation_matches_run_record"
_GLOBAL_RECORD = "uq_reconciliation_matches_global_record"


def _unique(name, columns, condition):
    clause = sa.text(condition)
    op.create_index(
        name, "reconciliation_matches", columns, unique=True,
        sqlite_where=clause, postgresql_where=clause,
    )


def _enable_sqlite_history_protection():
    for operation in ("update", "delete"):
        op.execute(sa.text(f"""
            CREATE TRIGGER trg_reconciliation_matches_append_only_{operation}
            BEFORE {operation.upper()} ON reconciliation_matches
            BEGIN SELECT RAISE(ABORT, 'reconciliation results are append-only'); END
        """))


def upgrade():
    sqlite = op.get_bind().dialect.name == "sqlite"
    op.drop_index(_GLOBAL_REFERENCE, table_name="reconciliation_matches")
    with op.batch_alter_table("reconciliation_matches") as batch:
        batch.drop_constraint(_RUN_REFERENCE, type_="unique")
        batch.add_column(sa.Column("transaction_record_id", sa.String()))
        batch.create_foreign_key(
            "fk_reconciliation_match_transaction_tenant", "transactions",
            ["tenant_id", "transaction_record_id"], ["tenant_id", "id"], ondelete="RESTRICT",
        )
        batch.create_foreign_key(
            "fk_reconciliation_match_run_item", "reconciliation_batch_run_items",
            ["tenant_id", "reconciliation_run_id", "transaction_record_id"],
            ["tenant_id", "run_id", "transaction_id"], ondelete="RESTRICT",
        )
    if not sqlite:
        op.execute("ALTER TABLE reconciliation_matches DISABLE TRIGGER trg_reconciliation_matches_append_only")
    # Link historical evidence only if there is one possible source and, for a
    # run, that source is a recorded member of the run.
    op.execute(sa.text("""
        UPDATE reconciliation_matches
        SET transaction_record_id = (
            SELECT MIN(t.id)
            FROM transactions t
            WHERE t.tenant_id = reconciliation_matches.tenant_id
              AND t.trans_id = reconciliation_matches.transaction_id
            HAVING COUNT(*) = 1
               AND (
                   reconciliation_matches.reconciliation_run_id IS NULL
                   OR COUNT(CASE WHEN EXISTS (
                       SELECT 1 FROM reconciliation_batch_run_items i
                       WHERE i.tenant_id = t.tenant_id
                         AND i.run_id = reconciliation_matches.reconciliation_run_id
                         AND i.transaction_id = t.id
                   ) THEN 1 END) = 1
               )
        )
    """))
    if sqlite:
        _enable_sqlite_history_protection()
    else:
        op.execute("ALTER TABLE reconciliation_matches ENABLE TRIGGER trg_reconciliation_matches_append_only")
    _unique(_RUN_REFERENCE, ["tenant_id", "reconciliation_run_id", "transaction_id"],
            "reconciliation_run_id IS NOT NULL AND transaction_record_id IS NULL")
    _unique(_GLOBAL_REFERENCE, ["tenant_id", "transaction_id"],
            "reconciliation_run_id IS NULL AND transaction_record_id IS NULL")
    _unique(_RUN_RECORD, ["tenant_id", "reconciliation_run_id", "transaction_record_id"],
            "reconciliation_run_id IS NOT NULL AND transaction_record_id IS NOT NULL")
    _unique(_GLOBAL_RECORD, ["tenant_id", "transaction_record_id"],
            "reconciliation_run_id IS NULL AND transaction_record_id IS NOT NULL")


def downgrade():
    if op.get_bind().execute(sa.text(
        "SELECT 1 FROM reconciliation_matches WHERE transaction_record_id IS NOT NULL LIMIT 1"
    )).scalar():
        raise RuntimeError(
            "Downgrade would discard reconciliation source identities. "
            "Roll forward or restore a verified pre-upgrade backup."
        )
    for index in (_RUN_RECORD, _GLOBAL_RECORD, _RUN_REFERENCE, _GLOBAL_REFERENCE):
        op.drop_index(index, table_name="reconciliation_matches")
    with op.batch_alter_table("reconciliation_matches") as batch:
        batch.drop_constraint("fk_reconciliation_match_run_item", type_="foreignkey")
        batch.drop_constraint("fk_reconciliation_match_transaction_tenant", type_="foreignkey")
        batch.drop_column("transaction_record_id")
        batch.create_unique_constraint(_RUN_REFERENCE, ["tenant_id", "reconciliation_run_id", "transaction_id"])
    _unique(_GLOBAL_REFERENCE, ["tenant_id", "transaction_id"], "reconciliation_run_id IS NULL")
    if op.get_bind().dialect.name == "sqlite":
        _enable_sqlite_history_protection()
