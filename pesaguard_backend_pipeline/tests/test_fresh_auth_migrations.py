from __future__ import annotations

import importlib.util
from pathlib import Path

from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import create_engine, inspect


VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"


def _load_migration(filename: str):
    spec = importlib.util.spec_from_file_location(filename.removesuffix(".py"), VERSIONS / filename)
    assert spec is not None and spec.loader is not None
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)
    return migration


def test_fresh_database_creates_and_hardens_user_sessions():
    harden = _load_migration("20260925_harden_user_sessions.py")
    create = _load_migration("20260925_create_user_sessions.py")
    engine = create_engine("sqlite:///:memory:")

    with engine.begin() as connection:
        with Operations.context(MigrationContext.configure(connection)):
            harden.upgrade()
            create.upgrade()

        columns = {column["name"] for column in inspect(connection).get_columns("user_sessions")}
        assert {
            "tenant_id",
            "state",
            "last_activity_at",
            "expires_at",
            "absolute_expires_at",
            "mfa_verified",
        } <= columns

    engine.dispose()


def test_fresh_database_can_encrypt_oidc_secrets_before_provider_creation(monkeypatch):
    encrypt = _load_migration("20261002_encrypt_oidc_client_secrets.py")
    create = _load_migration("20261002_create_oidc_providers.py")
    monkeypatch.setattr(encrypt, "context", type("Context", (), {"is_offline_mode": lambda: False}))
    engine = create_engine("sqlite:///:memory:")

    with engine.begin() as connection:
        with Operations.context(MigrationContext.configure(connection)):
            encrypt.upgrade()
            create.upgrade()

        assert inspect(connection).has_table("oidc_providers")
        columns = {column["name"] for column in inspect(connection).get_columns("oidc_providers")}
        assert {"tenant_id", "client_id", "client_secret"} <= columns

    engine.dispose()
