import importlib.util
from pathlib import Path

import pytest
import sqlalchemy as sa
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.operations import Operations
from alembic.script import ScriptDirectory
from sqlalchemy.exc import DBAPIError


_MIGRATION_PATH = (
    Path(__file__).resolve().parents[1]
    / "alembic"
    / "versions"
    / "20261269_transaction_organization_integrity.py"
)
_MIGRATION_SPEC = importlib.util.spec_from_file_location(
    "transaction_organization_integrity_migration",
    _MIGRATION_PATH,
)
assert _MIGRATION_SPEC is not None and _MIGRATION_SPEC.loader is not None
_MIGRATION = importlib.util.module_from_spec(_MIGRATION_SPEC)
_MIGRATION_SPEC.loader.exec_module(_MIGRATION)


def test_import_migration_head_merges_import_and_reconciliation_branches():
    config = Config(str(Path(__file__).resolve().parents[2] / "alembic.ini"))
    scripts = ScriptDirectory.from_config(config)
    head = scripts.get_revision("20261271_merge_import_and_reconciliation_heads")

    assert len(scripts.get_heads()) == 1
    assert set(head.down_revision) == {
        "20261270_import_deduplication_and_retry",
        "20261270_auditable_reconciliation_runs",
    }


def _legacy_schema(engine):
    metadata = sa.MetaData()
    organizations = sa.Table(
        "organizations",
        metadata,
        sa.Column("id", sa.String, primary_key=True),
        sa.Column("tenant_id", sa.String, nullable=False),
        sa.UniqueConstraint("id", "tenant_id", name="uq_organizations_id_tenant"),
    )
    sa.Table(
        "mpesa_integrations",
        metadata,
        sa.Column("id", sa.String, primary_key=True),
        sa.Column("tenant_id", sa.String, nullable=False),
        sa.Column("organization_id", sa.String, nullable=False),
        sa.Column("shortcode", sa.String, nullable=False),
    )
    sa.Table(
        "payment_providers",
        metadata,
        sa.Column("id", sa.String, primary_key=True),
        sa.Column("tenant_id", sa.String, nullable=False),
        sa.Column("organization_id", sa.String),
    )
    sa.Table(
        "import_jobs",
        metadata,
        sa.Column("id", sa.String, primary_key=True),
        sa.Column("tenant_id", sa.String, nullable=False),
        sa.Column("organization_id", sa.String),
    )
    sa.Table(
        "lineage_records",
        metadata,
        sa.Column("id", sa.String, primary_key=True),
        sa.Column("tenant_id", sa.String, nullable=False),
        sa.Column("transaction_id", sa.String, nullable=False),
        sa.Column("job_id", sa.String),
    )
    sa.Table(
        "transactions",
        metadata,
        sa.Column("id", sa.String, primary_key=True),
        sa.Column("trans_id", sa.String, nullable=False),
        sa.Column("tenant_id", sa.String, nullable=False),
        sa.Column("provider_account_id", sa.String, nullable=False),
        sa.Column("provider", sa.String, nullable=False),
        sa.Column("idempotency_key", sa.String(255), nullable=False),
        sa.Column("external_reference", sa.String(255)),
        sa.Column("provider_transaction_id", sa.String(255), nullable=False),
        sa.Column("trans_amount", sa.Numeric(18, 2), nullable=False),
        sa.Column("currency", sa.String(3), nullable=False),
        sa.Column("msisdn", sa.String, nullable=False),
        sa.Column("business_short_code", sa.String, nullable=False),
        sa.Column("trans_time", sa.String, nullable=False),
        sa.Column("raw_payload", sa.JSON, nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("created_at", sa.DateTime),
        sa.UniqueConstraint(
            "tenant_id", "provider_account_id", "trans_id",
            name="uq_transaction_scope_trans_id",
        ),
        sa.UniqueConstraint(
            "tenant_id", "provider", "provider_transaction_id",
            name="uq_transaction_provider_reference",
        ),
        sa.UniqueConstraint(
            "tenant_id", "provider", "external_reference",
            name="uq_transaction_external_reference",
        ),
        sa.Index(
            "ix_transaction_scope_trans_id",
            "tenant_id", "provider_account_id", "trans_id",
        ),
    )
    sa.Table(
        "idempotency_records",
        metadata,
        sa.Column("id", sa.String, primary_key=True),
        sa.Column("tenant_id", sa.String, nullable=False),
        sa.Column("provider", sa.String, nullable=False),
        sa.Column("idempotency_key", sa.String(255), nullable=False),
        sa.Column("provider_transaction_id", sa.String(255), nullable=False),
        sa.Column("external_reference", sa.String(255)),
        sa.Column("request_hash", sa.String(64), nullable=False),
        sa.UniqueConstraint(
            "tenant_id", "provider", "idempotency_key",
            name="uq_idempotency_request",
        ),
        sa.UniqueConstraint(
            "tenant_id", "provider", "provider_transaction_id",
            name="uq_idempotency_provider_reference",
        ),
    )
    sa.Table("transaction_events", metadata, sa.Column("id", sa.String, primary_key=True))
    sa.Table("audit_events", metadata, sa.Column("id", sa.String, primary_key=True))
    metadata.create_all(engine)


def _run_migration(connection):
    context = MigrationContext.configure(connection)
    with Operations.context(context):
        _MIGRATION.upgrade()


def _transaction():
    return {
        "id": "txn-1",
        "trans_id": "provider-ref-1",
        "tenant_id": "tenant-1",
        "provider_account_id": "source-1",
        "provider": "mpesa",
        "idempotency_key": "transid:provider-ref-1",
        "external_reference": "invoice-1",
        "provider_transaction_id": "provider-ref-1",
        "trans_amount": 10,
        "currency": "KES",
        "msisdn": "masked",
        "business_short_code": "123456",
        "trans_time": "2026-01-01T09:00:00Z",
        "raw_payload": '{"TransID":"provider-ref-1"}',
        "status": "RECEIVED",
    }


def test_migration_backfills_scope_and_enforces_immutable_transaction_facts():
    engine = sa.create_engine("sqlite://")
    _legacy_schema(engine)
    with engine.begin() as connection:
        connection.execute(
            sa.text("INSERT INTO organizations (id, tenant_id) VALUES ('org-1', 'tenant-1')")
        )
        connection.execute(sa.text(
            "INSERT INTO mpesa_integrations (id, tenant_id, organization_id, shortcode) "
            "VALUES ('source-1', 'tenant-1', 'org-1', '123456')"
        ))
        connection.execute(sa.text(
            "INSERT INTO transactions "
            "(id, trans_id, tenant_id, provider_account_id, provider, idempotency_key, "
            "external_reference, provider_transaction_id, trans_amount, currency, msisdn, "
            "business_short_code, trans_time, raw_payload, status) "
            "VALUES (:id, :trans_id, :tenant_id, :provider_account_id, :provider, "
            ":idempotency_key, :external_reference, :provider_transaction_id, :trans_amount, "
            ":currency, :msisdn, :business_short_code, :trans_time, :raw_payload, :status)"
        ), _transaction())
        connection.execute(sa.text(
            "INSERT INTO idempotency_records "
            "(id, tenant_id, provider, idempotency_key, provider_transaction_id, request_hash) "
            "VALUES ('idem-1', 'tenant-1', 'mpesa', 'transid:provider-ref-1', "
            "'provider-ref-1', 'hash-1')"
        ))
        connection.execute(sa.text(
            "INSERT INTO idempotency_records "
            "(id, tenant_id, provider, idempotency_key, provider_transaction_id, request_hash) "
            "VALUES ('idem-generic', 'tenant-1', 'fraud-analysis', 'risk-request-1', "
            "'risk-request-reference', 'hash-risk')"
        ))
        _run_migration(connection)

    with engine.begin() as connection:
        assert connection.execute(
            sa.text("SELECT organization_id FROM transactions WHERE id = 'txn-1'")
        ).scalar_one() == "org-1"
        assert connection.execute(
            sa.text(
                "SELECT organization_id, provider_account_id FROM idempotency_records "
                "WHERE id = 'idem-1'"
            )
        ).one() == ("org-1", "source-1")
        assert connection.execute(
            sa.text(
                "SELECT organization_id, provider_account_id FROM idempotency_records "
                "WHERE id = 'idem-generic'"
            )
        ).one() == (None, None)

        with pytest.raises(DBAPIError, match="transaction source facts are immutable"):
            connection.execute(sa.text(
                "UPDATE transactions SET trans_amount = 11 WHERE id = 'txn-1'"
            ))
        with pytest.raises(DBAPIError, match="transaction records are non-destructible"):
            connection.execute(sa.text("DELETE FROM transactions WHERE id = 'txn-1'"))

        connection.execute(sa.text(
            "UPDATE transactions SET status = 'VALIDATED' WHERE id = 'txn-1'"
        ))
        with pytest.raises(DBAPIError, match="invalid transaction status transition"):
            connection.execute(sa.text(
                "UPDATE transactions SET status = 'RECONCILED' WHERE id = 'txn-1'"
            ))


def test_migration_refuses_transactions_without_unambiguous_organization_evidence():
    engine = sa.create_engine("sqlite://")
    _legacy_schema(engine)
    with engine.begin() as connection:
        connection.execute(sa.text(
            "INSERT INTO organizations (id, tenant_id) VALUES ('org-1', 'tenant-1')"
        ))
        connection.execute(sa.text(
            "INSERT INTO transactions "
            "(id, trans_id, tenant_id, provider_account_id, provider, idempotency_key, "
            "external_reference, provider_transaction_id, trans_amount, currency, msisdn, "
            "business_short_code, trans_time, raw_payload, status) "
            "VALUES (:id, :trans_id, :tenant_id, :provider_account_id, :provider, "
            ":idempotency_key, :external_reference, :provider_transaction_id, :trans_amount, "
            ":currency, :msisdn, :business_short_code, :trans_time, :raw_payload, :status)"
        ), _transaction())

        with pytest.raises(RuntimeError, match="backfill is incomplete or ambiguous"):
            _run_migration(connection)
