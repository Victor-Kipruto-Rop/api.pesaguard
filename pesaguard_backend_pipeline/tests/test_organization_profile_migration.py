from __future__ import annotations

import importlib.util
from pathlib import Path

from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import create_engine, inspect, text


MIGRATION_PATH = (
    Path(__file__).parents[1]
    / "alembic"
    / "versions"
    / "20261030_organization_profile_lookup_fields.py"
)


def _load_migration():
    spec = importlib.util.spec_from_file_location(
        "organization_profile_lookup_fields",
        MIGRATION_PATH,
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_migration_adds_organization_profile_lookup_fields_to_existing_table():
    engine = create_engine("sqlite:///:memory:")
    with engine.begin() as connection:
        connection.execute(text(
            """
            CREATE TABLE organizations (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                name TEXT NOT NULL,
                slug TEXT NOT NULL
            )
            """
        ))
        migration_context = MigrationContext.configure(connection)
        with Operations.context(migration_context):
            _load_migration().upgrade()

        columns = {column["name"] for column in inspect(connection).get_columns("organizations")}
        indexes = {index["name"] for index in inspect(connection).get_indexes("organizations")}

        assert {"registration_number", "tax_pin"} <= columns
        assert {
            "ix_organizations_registration_number",
            "ix_organizations_tax_pin",
            "ix_organizations_tenant_registration",
            "ix_organizations_tenant_tax_pin",
        } <= indexes
