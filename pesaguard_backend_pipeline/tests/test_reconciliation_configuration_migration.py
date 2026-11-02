from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import create_engine, text
from sqlalchemy.exc import IntegrityError


MIGRATION_PATH = (
    Path(__file__).parents[1]
    / "alembic"
    / "versions"
    / "20261026_reconciliation_configurations.py"
)


def _load_migration():
    spec = importlib.util.spec_from_file_location("reconciliation_configurations", MIGRATION_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_migration_enforces_tenant_version_and_single_active_configuration():
    engine = create_engine("sqlite:///:memory:")
    with engine.begin() as connection:
        migration_context = MigrationContext.configure(connection)
        with Operations.context(migration_context):
            _load_migration().upgrade()

        insert = text(
            """
            INSERT INTO reconciliation_configurations (
                id, tenant_id, version, configuration, is_active,
                idempotency_key, request_sha256, created_by
            ) VALUES (
                :id, :tenant_id, :version, '{}', :is_active,
                :idempotency_key, :request_sha256, 'test-user'
            )
            """
        )
        connection.execute(insert, {
            "id": "config-a-v1",
            "tenant_id": "tenant-a",
            "version": 1,
            "is_active": True,
            "idempotency_key": "save-v1",
            "request_sha256": "a" * 64,
        })
        connection.execute(insert, {
            "id": "config-a-v2",
            "tenant_id": "tenant-a",
            "version": 2,
            "is_active": False,
            "idempotency_key": "save-v2",
            "request_sha256": "b" * 64,
        })
        connection.execute(insert, {
            "id": "config-b-v1",
            "tenant_id": "tenant-b",
            "version": 1,
            "is_active": True,
            "idempotency_key": "save-v1",
            "request_sha256": "c" * 64,
        })

        with pytest.raises(IntegrityError):
            connection.execute(insert, {
                "id": "config-a-v3",
                "tenant_id": "tenant-a",
                "version": 3,
                "is_active": True,
                "idempotency_key": "save-v3",
                "request_sha256": "d" * 64,
            })

        assert connection.execute(
            text("SELECT COUNT(*) FROM reconciliation_configurations WHERE tenant_id='tenant-a'")
        ).scalar_one() == 2
    engine.dispose()
