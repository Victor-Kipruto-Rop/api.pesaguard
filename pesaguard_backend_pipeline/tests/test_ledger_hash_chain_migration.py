from __future__ import annotations

import importlib.util
import json
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import create_engine, inspect, text

from double_entry_ledger import _compute_ledger_transaction_hash


MIGRATION_PATH = (
    Path(__file__).parents[1]
    / "alembic"
    / "versions"
    / "20261027_ledger_transaction_hash_chain.py"
)


def _load_migration():
    spec = importlib.util.spec_from_file_location("ledger_hash_chain", MIGRATION_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_migration_backfills_posted_transaction_hashes_and_downgrades():
    engine = create_engine("sqlite:///:memory:")
    with engine.begin() as connection:
        connection.exec_driver_sql(
            """
            CREATE TABLE ledger_transactions (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                ledger_id TEXT NOT NULL,
                external_id TEXT NOT NULL,
                description TEXT,
                status TEXT NOT NULL,
                effective_at DATETIME NOT NULL,
                posted_at DATETIME,
                metadata JSON NOT NULL,
                created_at DATETIME NOT NULL
            )
            """
        )
        connection.exec_driver_sql(
            """
            CREATE TABLE ledger_entries (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                ledger_transaction_id TEXT NOT NULL,
                ledger_account_id TEXT NOT NULL,
                direction TEXT NOT NULL,
                amount_minor INTEGER NOT NULL,
                currency TEXT NOT NULL,
                memo TEXT
            )
            """
        )
        for transaction_id in ("tx-1", "tx-2"):
            connection.execute(
                text(
                    """
                    INSERT INTO ledger_transactions
                        (id, tenant_id, ledger_id, external_id, description, status,
                         effective_at, posted_at, metadata, created_at)
                    VALUES
                        (:id, 'tenant-a', 'ledger-a', :external_id, NULL, 'posted',
                         :effective_at, :posted_at, '{}', :created_at)
                    """
                ),
                {
                    "id": transaction_id,
                    "external_id": transaction_id,
                    "effective_at": datetime(2026, 10, 1, tzinfo=timezone.utc),
                    "posted_at": datetime(2026, 10, 1, tzinfo=timezone.utc),
                    "created_at": datetime(2026, 10, 1, tzinfo=timezone.utc),
                },
            )
            for entry_id, direction in (
                (f"{transaction_id}-debit", "debit"),
                (f"{transaction_id}-credit", "credit"),
            ):
                connection.execute(
                    text(
                        """
                        INSERT INTO ledger_entries
                            (id, tenant_id, ledger_transaction_id, ledger_account_id,
                             direction, amount_minor, currency, memo)
                        VALUES
                            (:id, 'tenant-a', :transaction_id, :account_id,
                             :direction, 100, 'KES', NULL)
                        """
                    ),
                    {
                        "id": entry_id,
                        "transaction_id": transaction_id,
                        "account_id": f"account-{direction}",
                        "direction": direction,
                    },
                )

        migration_context = MigrationContext.configure(connection)
        with Operations.context(migration_context):
            migration = _load_migration()
            migration.upgrade()

        rows = connection.execute(
            text(
                """
                SELECT id, chain_sequence, previous_row_hash, row_hash
                FROM ledger_transactions ORDER BY chain_sequence
                """
            )
        ).mappings().all()
        assert [row["chain_sequence"] for row in rows] == [1, 2]
        assert rows[0]["previous_row_hash"] is None
        assert rows[1]["previous_row_hash"] == rows[0]["row_hash"]
        assert all(len(row["row_hash"]) == 64 for row in rows)
        for transaction in connection.execute(
            text("SELECT * FROM ledger_transactions")
        ).mappings():
            effective_at = transaction["effective_at"]
            posted_at = transaction["posted_at"]
            created_at = transaction["created_at"]
            entries = [
                SimpleNamespace(**entry)
                for entry in connection.execute(
                    text(
                        """
                        SELECT id, ledger_account_id, direction, amount_minor,
                               currency, memo
                        FROM ledger_entries
                        WHERE ledger_transaction_id = :transaction_id
                        ORDER BY id
                        """
                    ),
                    {"transaction_id": transaction["id"]},
                ).mappings()
            ]
            application_transaction = SimpleNamespace(
                tenant_id=transaction["tenant_id"],
                ledger_id=transaction["ledger_id"],
                id=transaction["id"],
                external_id=transaction["external_id"],
                description=transaction["description"],
                status=transaction["status"],
                effective_at=(
                    datetime.fromisoformat(effective_at)
                    if isinstance(effective_at, str)
                    else effective_at
                ),
                posted_at=(
                    datetime.fromisoformat(posted_at)
                    if isinstance(posted_at, str)
                    else posted_at
                ),
                created_at=(
                    datetime.fromisoformat(created_at)
                    if isinstance(created_at, str)
                    else created_at
                ),
                ledger_metadata=json.loads(transaction["metadata"]),
                chain_sequence=transaction["chain_sequence"],
                previous_row_hash=transaction["previous_row_hash"],
            )
            assert transaction["row_hash"] == _compute_ledger_transaction_hash(
                application_transaction, entries
            )

        with Operations.context(migration_context):
            migration.downgrade()
        columns = {
            column["name"]
            for column in inspect(connection).get_columns("ledger_transactions")
        }
        assert not {"chain_sequence", "previous_row_hash", "row_hash"} & columns
    engine.dispose()
