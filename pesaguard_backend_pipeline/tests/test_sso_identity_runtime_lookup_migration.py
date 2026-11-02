import importlib.util
from pathlib import Path


def test_sso_identity_runtime_lookup_migration_is_least_privilege():
    migration_path = (
        Path(__file__).resolve().parents[1]
        / "alembic"
        / "versions"
        / "20261029_sso_identity_runtime_lookup.py"
    )
    assert migration_path.is_file()
    spec = importlib.util.spec_from_file_location(
        "sso_identity_runtime_lookup_migration",
        migration_path,
    )
    assert spec is not None and spec.loader is not None
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)

    assert migration.revision == "20261029_sso_identity_runtime_lookup"
    assert migration.down_revision == "20261028_provider_catalog_read_grant"
    assert migration._EXTERNAL_IDENTITY_PRIVILEGES == ("SELECT", "INSERT", "UPDATE")
    assert migration._UNEXPECTED_TABLE_PRIVILEGES == (
        "DELETE",
        "REFERENCES",
        "TRIGGER",
        "TRUNCATE",
    )
    functions_sql = "\n".join(migration._LOOKUP_FUNCTIONS_SQL)
    assert "SECURITY DEFINER" in functions_sql
    assert "SET search_path TO pg_catalog, public" in functions_sql
    assert "SET row_security TO off" in functions_sql
    assert "LIMIT 2" in functions_sql
    assert "claims" not in functions_sql
    assert "password_hash" not in functions_sql
