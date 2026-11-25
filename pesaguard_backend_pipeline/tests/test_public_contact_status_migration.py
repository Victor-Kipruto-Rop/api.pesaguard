import importlib.util
from pathlib import Path

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import create_engine, text
from sqlalchemy.exc import IntegrityError


def _migration_module():
    migration_path = (
        Path(__file__).resolve().parents[1]
        / "alembic"
        / "versions"
        / "20261229_public_contact_status_history.py"
    )
    spec = importlib.util.spec_from_file_location(
        "public_contact_status_history_migration",
        migration_path,
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_status_history_migration_expands_statuses_and_enforces_append_only():
    engine = create_engine("sqlite://")
    migration = _migration_module()
    try:
        with engine.begin() as connection:
            connection.exec_driver_sql(
                "CREATE TABLE public_contact_enquiries ("
                "id VARCHAR(36) PRIMARY KEY NOT NULL, "
                "status VARCHAR(32) NOT NULL, "
                "CONSTRAINT ck_public_contact_status CHECK "
                "(status IN ('new', 'open', 'assigned', 'in_progress', "
                "'waiting_for_customer', 'resolved', 'closed')))"
            )
            context = MigrationContext.configure(connection)
            with Operations.context(context):
                migration.upgrade()

            connection.execute(
                text("INSERT INTO public_contact_enquiries (id, status) VALUES ('request-1', 'reopened')")
            )
            connection.execute(
                text(
                    "INSERT INTO public_contact_status_history "
                    "(id, enquiry_id, to_status, actor_type) "
                    "VALUES ('history-1', 'request-1', 'reopened', 'customer')"
                )
            )
            with pytest.raises(IntegrityError):
                connection.execute(
                    text(
                        "DELETE FROM public_contact_status_history "
                        "WHERE id = 'history-1'"
                    )
                )
    finally:
        engine.dispose()
