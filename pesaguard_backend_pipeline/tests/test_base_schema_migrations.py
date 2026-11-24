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
    def test_complete_customer_lifecycle_migration_round_trips(self):
        migration = load_revision("20261123_complete_customer_lifecycle.py")
        self.assertEqual(migration.down_revision, "20261122_post_onboarding_lifecycle")

        engine = sa.create_engine("sqlite://")
        try:
            with engine.begin() as connection:
                connection.execute(sa.text(
                    "CREATE TABLE organizations "
                    "(id VARCHAR(64) PRIMARY KEY, onboarding_method VARCHAR(32) NOT NULL, "
                    "CONSTRAINT ck_organizations_onboarding_method "
                    "CHECK(onboarding_method IN ('SELF_SERVICE','ASSISTED'))) "
                ))
                connection.execute(sa.text(
                    "CREATE TABLE onboarding_submissions "
                    "(id VARCHAR(64) PRIMARY KEY, onboarding_method VARCHAR(32) NOT NULL, "
                    "CONSTRAINT ck_onboarding_submission_method "
                    "CHECK(onboarding_method IN ('SELF_SERVICE','ASSISTED'))) "
                ))
                connection.execute(sa.text(
                    "CREATE TABLE onboarding_application_decisions "
                    "(id VARCHAR(64) PRIMARY KEY, decision VARCHAR(32), "
                    "CONSTRAINT ck_onboarding_application_decision_type "
                    "CHECK(1=1))"
                ))
                connection.execute(sa.text(
                    "CREATE TABLE organization_invitations "
                    "(id VARCHAR(64) PRIMARY KEY)"
                ))
                context = MigrationContext.configure(connection)
                with Operations.context(context):
                    migration.upgrade()

                columns = {
                    column["name"]
                    for column in sa.inspect(connection).get_columns(
                        "onboarding_verification_requests"
                    )
                }
                self.assertTrue({
                    "id",
                    "tenant_id",
                    "organization_id",
                    "submission_id",
                    "decision_id",
                    "requester_user_id",
                    "status",
                    "requirements",
                    "customer_message",
                    "requested_at",
                } <= columns)
        finally:
            engine.dispose()

    def test_onboarding_provisioning_step_migration_round_trips(self):
        migration = load_revision("20261221_onboarding_provisioning_steps.py")
        self.assertEqual(migration.down_revision, "20261220_assisted_case_evidence")

        engine = sa.create_engine("sqlite://")
        try:
            with engine.begin() as connection:
                connection.execute(sa.text(
                    "CREATE TABLE onboarding_provisioning_jobs "
                    "(id VARCHAR(64) PRIMARY KEY)"
                ))
                context = MigrationContext.configure(connection)
                with Operations.context(context):
                    migration.upgrade()

                columns = {
                    column["name"]
                    for column in sa.inspect(connection).get_columns(
                        "onboarding_provisioning_steps"
                    )
                }
                self.assertTrue({
                    "id",
                    "tenant_id",
                    "organization_id",
                    "submission_id",
                    "job_id",
                    "attempt_number",
                    "step_order",
                    "step_key",
                    "status",
                    "error_code",
                    "created_at",
                    "completed_at",
                } <= columns)

                with Operations.context(context):
                    migration.downgrade()
                self.assertNotIn(
                    "onboarding_provisioning_steps",
                    sa.inspect(connection).get_table_names(),
                )
        finally:
            engine.dispose()

    def test_audit_outbox_accepts_the_full_generated_audit_id(self):
        from action_audit import AUDIT_ID_LENGTH, AuditOutboxEntry, generate_audit_id

        migration = load_revision("20261208_expand_audit_outbox_id.py")
        self.assertEqual(migration.down_revision, "20261207_mpesa_operations")
        self.assertEqual(AUDIT_ID_LENGTH, 38)
        self.assertEqual(len(generate_audit_id()), AUDIT_ID_LENGTH)
        self.assertEqual(AuditOutboxEntry.__table__.c.audit_id.type.length, AUDIT_ID_LENGTH)

        engine = sa.create_engine("sqlite://")
        try:
            with engine.begin() as connection:
                connection.execute(sa.text(
                    "CREATE TABLE audit_outbox_entries "
                    "(id VARCHAR(64) PRIMARY KEY, audit_id VARCHAR(37) NOT NULL)"
                ))
                context = MigrationContext.configure(connection)
                with Operations.context(context):
                    migration.upgrade()

                audit_id_column = next(
                    column for column in sa.inspect(connection).get_columns("audit_outbox_entries")
                    if column["name"] == "audit_id"
                )
                self.assertEqual(audit_id_column["type"].length, AUDIT_ID_LENGTH)
        finally:
            engine.dispose()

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
