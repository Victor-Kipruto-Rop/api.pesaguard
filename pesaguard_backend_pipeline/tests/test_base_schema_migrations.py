import importlib.util
import unittest
from pathlib import Path

import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"


def load_revision(filename):
    spec = importlib.util.spec_from_file_location(filename[:-3], VERSIONS / filename)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load migration {filename}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class BaseSchemaMigrationTests(unittest.TestCase):
    def test_base_session_table_exists_before_lifecycle_migration(self):
        base = load_revision("20260925_create_user_sessions.py")
        lifecycle = load_revision("20260925_harden_user_sessions.py")
        self.assertEqual(lifecycle.down_revision, base.revision)

        engine = sa.create_engine("sqlite://")
        try:
            with engine.begin() as connection:
                context = MigrationContext.configure(connection)
                with Operations.context(context):
                    base.upgrade()
                    lifecycle.upgrade()

                columns = {
                    column["name"]
                    for column in sa.inspect(connection).get_columns("user_sessions")
                }
                self.assertTrue(
                    {"id", "tenant_id", "user_id", "device_id", "issued_at", "last_activity_at"} <= columns
                )
        finally:
            engine.dispose()

    def test_oidc_provider_table_exists_before_secret_encryption(self):
        providers = load_revision("20261002_create_oidc_providers.py")
        encryption = load_revision("20261002_encrypt_oidc_client_secrets.py")
        self.assertEqual(encryption.down_revision, providers.revision)

        engine = sa.create_engine("sqlite://")
        try:
            with engine.begin() as connection:
                context = MigrationContext.configure(connection)
                with Operations.context(context):
                    providers.upgrade()

                columns = {
                    column["name"]
                    for column in sa.inspect(connection).get_columns("oidc_providers")
                }
                self.assertTrue({"id", "tenant_id", "client_secret"} <= columns)
        finally:
            engine.dispose()

    def test_transaction_provenance_table_exists_before_quality_migration(self):
        provenance = load_revision("20261018_create_transaction_provenances.py")
        quality = load_revision("20261102_dq_measurement_semantics.py")
        self.assertIn(provenance.revision, quality.down_revision)

        engine = sa.create_engine("sqlite://")
        try:
            with engine.begin() as connection:
                context = MigrationContext.configure(connection)
                with Operations.context(context):
                    provenance.upgrade()

                columns = {
                    column["name"]
                    for column in sa.inspect(connection).get_columns("transaction_provenances")
                }
                self.assertTrue(
                    {"id", "tenant_id", "transaction_id", "dq_completeness"} <= columns
                )
                self.assertNotIn("dq_dimension_status", columns)
        finally:
            engine.dispose()


if __name__ == "__main__":
    unittest.main()
