import importlib.util
from pathlib import Path

import pytest
import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy.exc import DBAPIError


MIGRATION_PATH = (
    Path(__file__).resolve().parents[1]
    / "alembic"
    / "versions"
    / "20261272_expected_payment_controls.py"
)


def _migration():
    spec = importlib.util.spec_from_file_location(
        "expected_payment_controls_migration",
        MIGRATION_PATH,
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _legacy_schema(connection):
    connection.execute(sa.text("""
        CREATE TABLE organizations (
            id VARCHAR(128) NOT NULL,
            tenant_id VARCHAR(128) NOT NULL,
            PRIMARY KEY (id),
            CONSTRAINT uq_organizations_id_tenant UNIQUE (id, tenant_id)
        )
    """))
    connection.execute(sa.text("""
        CREATE TABLE organization_memberships (
            id VARCHAR(128) PRIMARY KEY,
            tenant_id VARCHAR(128) NOT NULL,
            organization_id VARCHAR(128) NOT NULL,
            user_id VARCHAR(128) NOT NULL,
            active BOOLEAN NOT NULL
        )
    """))
    connection.execute(sa.text("""
        CREATE TABLE import_jobs (
            id VARCHAR(128) NOT NULL,
            tenant_id VARCHAR(128) NOT NULL,
            organization_id VARCHAR(128),
            uploader_user_id VARCHAR(128),
            CONSTRAINT uq_import_jobs_tenant_id UNIQUE (tenant_id, id)
        )
    """))
    connection.execute(sa.text("""
        CREATE TABLE expected_ledger_entries (
            id VARCHAR(128) PRIMARY KEY,
            tenant_id VARCHAR(128) NOT NULL,
            import_id VARCHAR(128) NOT NULL,
            row_number INTEGER NOT NULL,
            expected_reference VARCHAR(128) NOT NULL,
            expected_amount NUMERIC(18, 2) NOT NULL,
            currency VARCHAR(3) NOT NULL,
            payer_phone VARCHAR(16) NOT NULL,
            expected_at DATETIME NOT NULL,
            CONSTRAINT uq_expected_ledger_tenant_id UNIQUE (tenant_id, id),
            CONSTRAINT uq_expected_ledger_import_row UNIQUE (tenant_id, import_id, row_number),
            CONSTRAINT fk_expected_ledger_import_tenant
                FOREIGN KEY (import_id, tenant_id)
                REFERENCES import_jobs (id, tenant_id)
        )
    """))
    connection.execute(sa.text("""
        CREATE TABLE transactions (
            id VARCHAR(128) PRIMARY KEY,
            tenant_id VARCHAR(128) NOT NULL,
            organization_id VARCHAR(128) NOT NULL
        )
    """))
    connection.execute(sa.text("""
        INSERT INTO organizations (id, tenant_id) VALUES ('org-a', 'tenant-a')
    """))
    connection.execute(sa.text("""
        INSERT INTO import_jobs (id, tenant_id, organization_id, uploader_user_id)
        VALUES ('import-a', 'tenant-a', 'org-a', 'uploader-a')
    """))
    connection.execute(sa.text("""
        INSERT INTO expected_ledger_entries (
            id, tenant_id, import_id, row_number, expected_reference,
            expected_amount, currency, payer_phone, expected_at
        ) VALUES (
            'payment-a', 'tenant-a', 'import-a', 1, 'Invoice-A',
            25.00, 'KES', '254700000000', '2026-03-01 20:30:00'
        )
    """))


def test_migration_backfills_scope_due_date_and_enforces_immutable_evidence():
    migration = _migration()
    engine = sa.create_engine("sqlite://")
    try:
        with engine.begin() as connection:
            _legacy_schema(connection)
            context = MigrationContext.configure(connection)
            with Operations.context(context):
                migration.upgrade()

            payment = connection.execute(sa.text("""
                SELECT organization_id, expected_reference_normalized, due_at
                FROM expected_ledger_entries WHERE id = 'payment-a'
            """)).one()
            assert tuple(payment) == ("org-a", "INVOICE-A", "2026-03-01")

            connection.execute(sa.text("""
                INSERT INTO expected_payment_allocations (
                    id, tenant_id, organization_id, expected_payment_id,
                    transaction_id, transaction_reference, allocated_amount,
                    currency, created_by, created_at
                ) VALUES (
                    'allocation-a', 'tenant-a', 'org-a', 'payment-a',
                    'transaction-a', 'receipt-a', 10.00,
                    'KES', 'owner-a', CURRENT_TIMESTAMP
                )
            """))
            with pytest.raises(DBAPIError, match="immutable"):
                connection.execute(sa.text("""
                    UPDATE expected_payment_allocations
                    SET allocated_amount = 20.00 WHERE id = 'allocation-a'
                """))
    finally:
        engine.dispose()


def test_migration_refuses_rows_without_organization_evidence():
    migration = _migration()
    engine = sa.create_engine("sqlite://")
    try:
        with engine.begin() as connection:
            _legacy_schema(connection)
            connection.execute(sa.text(
                "UPDATE import_jobs SET organization_id = NULL WHERE id = 'import-a'"
            ))
            context = MigrationContext.configure(connection)
            with Operations.context(context), pytest.raises(RuntimeError, match="backfill is incomplete"):
                migration.upgrade()
    finally:
        engine.dispose()
