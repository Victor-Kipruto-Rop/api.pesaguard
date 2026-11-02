"""Add an append-only SHA-256 chain for posted double-entry transactions."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

from alembic import op
import sqlalchemy as sa


revision = "20261027_ledger_transaction_hash_chain"
down_revision = "20261026_reconciliation_configurations"
branch_labels = None
depends_on = None


def _canonical_datetime(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None or value.utcoffset() is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def _transaction_payload(transaction, entries, *, sequence, previous_hash):
    return {
        "tenant_id": transaction["tenant_id"],
        "ledger_id": transaction["ledger_id"],
        "transaction_id": transaction["id"],
        "external_id": transaction["external_id"],
        "description": transaction["description"],
        "status": transaction["status"],
        "effective_at": _canonical_datetime(transaction["effective_at"]),
        "posted_at": _canonical_datetime(transaction["posted_at"]),
        "created_at": _canonical_datetime(transaction["created_at"]),
        "metadata": transaction["metadata"] or {},
        "chain_sequence": sequence,
        "previous_row_hash": previous_hash,
        "entries": [
            {
                "id": entry["id"],
                "ledger_account_id": entry["ledger_account_id"],
                "direction": entry["direction"],
                "amount_minor": entry["amount_minor"],
                "currency": entry["currency"],
                "memo": entry["memo"],
            }
            for entry in entries
        ],
    }


def _install_posted_ledger_guards(bind: sa.engine.Connection) -> None:
    if bind.dialect.name != "postgresql":
        return
    op.execute(
        """
        CREATE FUNCTION pesaguard_guard_posted_ledger_transaction()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' AND OLD.status = 'posted' THEN
                RAISE EXCEPTION 'posted ledger transactions cannot be deleted';
            END IF;
            IF TG_OP = 'UPDATE' AND OLD.status = 'posted' THEN
                RAISE EXCEPTION 'posted ledger transactions are immutable';
            END IF;
            IF TG_OP = 'INSERT' AND NEW.status = 'posted' THEN
                RAISE EXCEPTION 'ledger transactions must be posted through the ledger service';
            END IF;
            IF TG_OP = 'UPDATE' AND OLD.status = 'pending' AND NEW.status = 'posted'
                AND (
                    NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
                    OR NEW.ledger_id IS DISTINCT FROM OLD.ledger_id
                    OR NEW.external_id IS DISTINCT FROM OLD.external_id
                    OR NEW.description IS DISTINCT FROM OLD.description
                    OR NEW.effective_at IS DISTINCT FROM OLD.effective_at
                    OR NEW.metadata IS DISTINCT FROM OLD.metadata
                    OR NEW.created_at IS DISTINCT FROM OLD.created_at
                ) THEN
                RAISE EXCEPTION 'financial transaction identity is immutable';
            END IF;
            IF TG_OP = 'DELETE' THEN
                RETURN OLD;
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE TRIGGER pesaguard_ledger_transaction_immutability
        BEFORE INSERT OR UPDATE OR DELETE ON ledger_transactions
        FOR EACH ROW EXECUTE FUNCTION pesaguard_guard_posted_ledger_transaction()
        """
    )
    op.execute(
        """
        CREATE FUNCTION pesaguard_guard_posted_ledger_entry()
        RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE transaction_status text;
        BEGIN
            SELECT status INTO transaction_status
            FROM ledger_transactions
            WHERE tenant_id = COALESCE(OLD.tenant_id, NEW.tenant_id)
              AND id = COALESCE(OLD.ledger_transaction_id, NEW.ledger_transaction_id);
            IF transaction_status = 'posted' THEN
                RAISE EXCEPTION 'entries for posted ledger transactions are immutable';
            END IF;
            IF TG_OP = 'DELETE' THEN
                RETURN OLD;
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE TRIGGER pesaguard_ledger_entry_immutability
        BEFORE INSERT OR UPDATE OR DELETE ON ledger_entries
        FOR EACH ROW EXECUTE FUNCTION pesaguard_guard_posted_ledger_entry()
        """
    )


def upgrade() -> None:
    with op.batch_alter_table("ledger_transactions") as batch_op:
        batch_op.add_column(sa.Column("chain_sequence", sa.Integer(), nullable=True))
        batch_op.add_column(
            sa.Column("previous_row_hash", sa.String(length=64), nullable=True)
        )
        batch_op.add_column(sa.Column("row_hash", sa.String(length=64), nullable=True))
        batch_op.create_unique_constraint(
            "uq_ledger_tx_chain_sequence",
            ["tenant_id", "ledger_id", "chain_sequence"],
        )

    bind = op.get_bind()
    metadata = sa.MetaData()
    transactions = sa.Table("ledger_transactions", metadata, autoload_with=bind)
    entries_table = sa.Table("ledger_entries", metadata, autoload_with=bind)
    rows = bind.execute(
        sa.select(transactions)
        .where(transactions.c.status == "posted")
        .order_by(
            transactions.c.tenant_id,
            transactions.c.ledger_id,
            transactions.c.created_at,
            transactions.c.id,
        )
    ).mappings()
    previous_by_ledger: dict[tuple[str, str], str] = {}
    sequence_by_ledger: dict[tuple[str, str], int] = {}
    for transaction in rows:
        ledger_key = (transaction["tenant_id"], transaction["ledger_id"])
        sequence = sequence_by_ledger.get(ledger_key, 0) + 1
        previous_hash = previous_by_ledger.get(ledger_key)
        entry_rows = bind.execute(
            sa.select(entries_table)
            .where(
                entries_table.c.tenant_id == transaction["tenant_id"],
                entries_table.c.ledger_transaction_id == transaction["id"],
            )
            .order_by(entries_table.c.id)
        ).mappings()
        payload = _transaction_payload(
            transaction,
            list(entry_rows),
            sequence=sequence,
            previous_hash=previous_hash,
        )
        canonical = json.dumps(
            payload,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        row_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        bind.execute(
            transactions.update()
            .where(transactions.c.id == transaction["id"])
            .values(
                chain_sequence=sequence,
                previous_row_hash=previous_hash,
                row_hash=row_hash,
            )
        )
        sequence_by_ledger[ledger_key] = sequence
        previous_by_ledger[ledger_key] = row_hash

    with op.batch_alter_table("ledger_transactions") as batch_op:
        batch_op.create_check_constraint(
            "ck_ledger_tx_posted_hash_required",
            "status != 'posted' OR (chain_sequence IS NOT NULL AND row_hash IS NOT NULL)",
        )
    _install_posted_ledger_guards(bind)


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("DROP TRIGGER IF EXISTS pesaguard_ledger_entry_immutability ON ledger_entries")
        op.execute("DROP FUNCTION IF EXISTS pesaguard_guard_posted_ledger_entry()")
        op.execute(
            "DROP TRIGGER IF EXISTS pesaguard_ledger_transaction_immutability "
            "ON ledger_transactions"
        )
        op.execute("DROP FUNCTION IF EXISTS pesaguard_guard_posted_ledger_transaction()")
    with op.batch_alter_table("ledger_transactions") as batch_op:
        batch_op.drop_constraint(
            "ck_ledger_tx_posted_hash_required",
            type_="check",
        )
        batch_op.drop_constraint(
            "uq_ledger_tx_chain_sequence",
            type_="unique",
        )
        batch_op.drop_column("row_hash")
        batch_op.drop_column("previous_row_hash")
        batch_op.drop_column("chain_sequence")
