import importlib.util
from pathlib import Path


def test_provider_catalog_runtime_migration_grants_only_tenant_scoped_reads():
    migration_path = (
        Path(__file__).resolve().parents[1]
        / "alembic"
        / "versions"
        / "20261028_provider_catalog_read_grant.py"
    )
    spec = importlib.util.spec_from_file_location("provider_catalog_read_grant", migration_path)
    assert spec is not None and spec.loader is not None
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)

    assert migration.revision == "20261028_provider_catalog_read_grant"
    assert migration.down_revision == "20261027_ledger_transaction_hash_chain"
    assert migration._PROVIDER_TABLE == "payment_providers"
    assert migration._PROVIDER_RUNTIME_PRIVILEGES == ("SELECT",)
    assert migration._UNEXPECTED_PRIVILEGES == (
        "DELETE",
        "INSERT",
        "REFERENCES",
        "TRIGGER",
        "TRUNCATE",
        "UPDATE",
    )
    assert migration._UNEXPECTED_COLUMN_PRIVILEGES == ("INSERT", "REFERENCES", "UPDATE")
    assert "tenant_id" in migration._EXPECTED_TENANT_POLICY
    assert "current_setting('app.tenant_id'" in migration._EXPECTED_TENANT_POLICY
