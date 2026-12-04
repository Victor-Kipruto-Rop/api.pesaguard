import importlib.util
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations
from mpesa_configuration import MpesaConfigurationService
from provider_management_service import ProviderManagementService
from sqlalchemy.orm import sessionmaker

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
PROVIDER_MIGRATION_TEST_ENVIRONMENT = {
    "MPESA_CREDENTIALS_ENCRYPTION_KEY": "11" * 32,
    "MPESA_CREDENTIALS_ENCRYPTION_KEY_VERSION": "1",
    "PROVIDER_ENCRYPTION_KEY": "provider-migration-test-key",
    "PROVIDER_ENCRYPTION_KEY_VERSION": "1",
}


def load_migration(filename):
    spec = importlib.util.spec_from_file_location(filename[:-3], VERSIONS / filename)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load migration {filename}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class BaseSchemaMigrationTests(unittest.TestCase):
    def test_column_mapping_draft_migration_round_trips_and_protects_rows(self):
        migration = load_migration("20261238_column_mapping_drafts.py")
        self.assertEqual(migration.down_revision, "20261237_manual_match_associations")

        engine = sa.create_engine("sqlite://")
        try:
            with engine.begin() as connection:
                connection.execute(sa.text(
                    "CREATE TABLE tenant_workflow_records ("
                    "id VARCHAR(64) PRIMARY KEY, "
                    "domain VARCHAR(40) NOT NULL, "
                    "CONSTRAINT ck_workflow_domain CHECK (domain IN ("
                    "'reconciliation_run','matching_rule','data_quality_finding',"
                    "'scheduled_reconciliation','settlement_review','refund_reversal_request',"
                    "'report_definition','report_run','fraud_investigation','privacy_request',"
                    "'support_case','manual_match_proposal')))"
                ))
                context = MigrationContext.configure(connection)
                with Operations.context(context):
                    migration.upgrade()

                connection.execute(sa.text(
                    "INSERT INTO tenant_workflow_records (id, domain) "
                    "VALUES ('mapping-draft', 'column_mapping')"
                ))
                with Operations.context(context):
                    with self.assertRaisesRegex(RuntimeError, "mapping drafts exist"):
                        migration.downgrade()
                connection.execute(sa.text(
                    "DELETE FROM tenant_workflow_records WHERE id = 'mapping-draft'"
                ))
                with Operations.context(context):
                    migration.downgrade()
                with self.assertRaises(sa.exc.IntegrityError):
                    connection.execute(sa.text(
                        "INSERT INTO tenant_workflow_records (id, domain) "
                        "VALUES ('mapping-draft', 'column_mapping')"
                    ))
        finally:
            engine.dispose()

    def test_validation_rule_draft_migration_round_trips_and_protects_rows(self):
        migration = load_migration("20261239_validation_rule_drafts.py")
        self.assertEqual(migration.down_revision, "20261238_column_mapping_drafts")

        engine = sa.create_engine("sqlite://")
        try:
            with engine.begin() as connection:
                connection.execute(sa.text(
                    "CREATE TABLE tenant_workflow_records ("
                    "id VARCHAR(64) PRIMARY KEY, "
                    "domain VARCHAR(40) NOT NULL, "
                    "CONSTRAINT ck_workflow_domain CHECK (domain IN ("
                    "'reconciliation_run','matching_rule','data_quality_finding',"
                    "'scheduled_reconciliation','settlement_review','refund_reversal_request',"
                    "'report_definition','report_run','fraud_investigation','privacy_request',"
                    "'support_case','manual_match_proposal','column_mapping')))"
                ))
                context = MigrationContext.configure(connection)
                with Operations.context(context):
                    migration.upgrade()

                connection.execute(sa.text(
                    "INSERT INTO tenant_workflow_records (id, domain) "
                    "VALUES ('validation-draft', 'validation_rule')"
                ))
                with Operations.context(context):
                    with self.assertRaisesRegex(RuntimeError, "rule drafts exist"):
                        migration.downgrade()
                connection.execute(sa.text(
                    "DELETE FROM tenant_workflow_records WHERE id = 'validation-draft'"
                ))
                with Operations.context(context):
                    migration.downgrade()
                with self.assertRaises(sa.exc.IntegrityError):
                    connection.execute(sa.text(
                        "INSERT INTO tenant_workflow_records (id, domain) "
                        "VALUES ('validation-draft', 'validation_rule')"
                    ))
        finally:
            engine.dispose()

    def test_import_pipeline_stage_migration_round_trips_and_protects_history(self):
        migration = load_migration("20261240_import_pipeline_stages.py")
        self.assertEqual(migration.down_revision, "20261239_validation_rule_drafts")

        engine = sa.create_engine("sqlite://")
        try:
            with engine.begin() as connection:
                connection.execute(sa.text(
                    "CREATE TABLE import_jobs ("
                    "id VARCHAR(64) PRIMARY KEY)"
                ))
                context = MigrationContext.configure(connection)
                with Operations.context(context):
                    migration.upgrade()

                columns = {
                    column["name"]
                    for column in sa.inspect(connection).get_columns("import_jobs")
                }
                self.assertIn("current_stage", columns)
                self.assertIn("pipeline_stage_history", columns)

                connection.execute(sa.text(
                    "INSERT INTO import_jobs (id, current_stage, pipeline_stage_history) "
                    "VALUES ('import-with-stages', 'completed', '[]')"
                ))
                with Operations.context(context):
                    with self.assertRaisesRegex(RuntimeError, "stage history exists"):
                        migration.downgrade()
                connection.execute(sa.text(
                    "DELETE FROM import_jobs WHERE id = 'import-with-stages'"
                ))
                with Operations.context(context):
                    migration.downgrade()
                downgraded_columns = {
                    column["name"]
                    for column in sa.inspect(connection).get_columns("import_jobs")
                }
                self.assertNotIn("current_stage", downgraded_columns)
                self.assertNotIn("pipeline_stage_history", downgraded_columns)
        finally:
            engine.dispose()

    def test_import_column_mapping_migration_round_trips_and_protects_snapshots(self):
        migration = load_migration("20261241_import_column_mapping_snapshot.py")
        self.assertEqual(migration.down_revision, "20261240_import_pipeline_stages")

        engine = sa.create_engine("sqlite://")
        try:
            with engine.begin() as connection:
                connection.execute(sa.text(
                    "CREATE TABLE import_jobs ("
                    "id VARCHAR(64) PRIMARY KEY)"
                ))
                context = MigrationContext.configure(connection)
                with Operations.context(context):
                    migration.upgrade()

                columns = {
                    column["name"]
                    for column in sa.inspect(connection).get_columns("import_jobs")
                }
                self.assertTrue({
                    "column_mapping_id",
                    "column_mapping_version",
                    "column_mapping_snapshot",
                }.issubset(columns))
                connection.execute(sa.text(
                    "INSERT INTO import_jobs "
                    "(id, column_mapping_id, column_mapping_version, column_mapping_snapshot) "
                    "VALUES ('mapped-import', 'mapping-1', 1, '{}')"
                ))
                with Operations.context(context):
                    with self.assertRaisesRegex(RuntimeError, "mapped import jobs exist"):
                        migration.downgrade()
                connection.execute(sa.text("DELETE FROM import_jobs WHERE id = 'mapped-import'"))
                with Operations.context(context):
                    migration.downgrade()
                downgraded = {
                    column["name"]
                    for column in sa.inspect(connection).get_columns("import_jobs")
                }
                self.assertTrue(columns.difference({
                    "column_mapping_id",
                    "column_mapping_version",
                    "column_mapping_snapshot",
                }).issubset(downgraded))
        finally:
            engine.dispose()

    def test_import_validation_rule_migration_round_trips_and_protects_snapshots(self):
        migration = load_migration("20261242_import_validation_rule_snapshots.py")
        self.assertEqual(migration.down_revision, "20261241_import_column_mapping_snapshot")

        engine = sa.create_engine("sqlite://")
        try:
            with engine.begin() as connection:
                connection.execute(sa.text(
                    "CREATE TABLE import_jobs (id VARCHAR(64) PRIMARY KEY)"
                ))
                context = MigrationContext.configure(connection)
                with Operations.context(context):
                    migration.upgrade()

                columns = {
                    column["name"]
                    for column in sa.inspect(connection).get_columns("import_jobs")
                }
                self.assertIn("validation_rule_snapshots", columns)
                connection.execute(sa.text(
                    "INSERT INTO import_jobs (id, validation_rule_snapshots) "
                    "VALUES ('rule-import', '[]')"
                ))
                with Operations.context(context):
                    with self.assertRaisesRegex(RuntimeError, "selected-rule import jobs exist"):
                        migration.downgrade()
                connection.execute(sa.text("DELETE FROM import_jobs WHERE id = 'rule-import'"))
                with Operations.context(context):
                    migration.downgrade()
                downgraded = {
                    column["name"]
                    for column in sa.inspect(connection).get_columns("import_jobs")
                }
                self.assertNotIn("validation_rule_snapshots", downgraded)
        finally:
            engine.dispose()

    def test_import_submission_correlation_migration_preserves_stored_ids(self):
        migration = load_migration("20261243_import_submission_correlation.py")
        self.assertEqual(migration.down_revision, "20261242_import_validation_rule_snapshots")

        engine = sa.create_engine("sqlite://")
        try:
            with engine.begin() as connection:
                connection.execute(sa.text(
                    "CREATE TABLE import_jobs (id VARCHAR(64) PRIMARY KEY)"
                ))
                context = MigrationContext.configure(connection)
                with Operations.context(context):
                    migration.upgrade()

                columns = {
                    column["name"]
                    for column in sa.inspect(connection).get_columns("import_jobs")
                }
                self.assertIn("submission_correlation_id", columns)
                connection.execute(sa.text(
                    "INSERT INTO import_jobs (id, submission_correlation_id) "
                    "VALUES ('correlated-import', 'request-correlation-1')"
                ))
                with Operations.context(context):
                    with self.assertRaisesRegex(RuntimeError, "stored IDs exist"):
                        migration.downgrade()
                connection.execute(sa.text(
                    "DELETE FROM import_jobs WHERE id = 'correlated-import'"
                ))
                with Operations.context(context):
                    migration.downgrade()
                downgraded = {
                    column["name"]
                    for column in sa.inspect(connection).get_columns("import_jobs")
                }
                self.assertNotIn("submission_correlation_id", downgraded)
        finally:
            engine.dispose()

    def test_import_uploader_migration_preserves_stored_identities(self):
        migration = load_migration("20261246_import_job_uploader_identity.py")
        self.assertEqual(migration.down_revision, "20261245_add_oidc_login_states")

        engine = sa.create_engine("sqlite://")
        try:
            with engine.begin() as connection:
                connection.execute(sa.text(
                    "CREATE TABLE import_jobs (id VARCHAR(64) PRIMARY KEY)"
                ))
                context = MigrationContext.configure(connection)
                with Operations.context(context):
                    migration.upgrade()

                columns = {
                    column["name"]
                    for column in sa.inspect(connection).get_columns("import_jobs")
                }
                self.assertIn("uploader_user_id", columns)
                connection.execute(sa.text(
                    "INSERT INTO import_jobs (id, uploader_user_id) "
                    "VALUES ('owned-import', 'verified-uploader')"
                ))
                with Operations.context(context):
                    with self.assertRaisesRegex(RuntimeError, "stored import ownership"):
                        migration.downgrade()
                connection.execute(sa.text(
                    "DELETE FROM import_jobs WHERE id = 'owned-import'"
                ))
                with Operations.context(context):
                    migration.downgrade()
                downgraded = {
                    column["name"]
                    for column in sa.inspect(connection).get_columns("import_jobs")
                }
                self.assertNotIn("uploader_user_id", downgraded)
        finally:
            engine.dispose()

    def test_provider_encryption_migration_preserves_mpesa_envelopes(self):
        migration = load_migration("20260908_encrypt_provider_configuration.py")

        with patch.dict(os.environ, PROVIDER_MIGRATION_TEST_ENVIRONMENT):
            mpesa_service = MpesaConfigurationService(sessionmaker())
            envelope = mpesa_service._encrypt(
                "provider-migration-test",
                "consumer_key",
                "test-mpesa-consumer-key",
            )
            migrated_credentials = migration._encrypt_credentials(
                migration._cipher(),
                {"consumer_key": envelope},
            )
            migrated_envelope = migrated_credentials["consumer_key"]

            self.assertIsInstance(migrated_envelope, dict)
            self.assertEqual(migrated_envelope["algorithm"], "AES-256-GCM")
            self.assertEqual(migrated_envelope["key_version"], 1)
            for field in ("iv", "auth_tag", "ciphertext"):
                self.assertEqual(migrated_envelope[field], envelope[field])
            self.assertEqual(
                mpesa_service._decrypt(
                    "provider-migration-test",
                    "consumer_key",
                    migrated_envelope,
                ),
                "test-mpesa-consumer-key",
            )

    def test_provider_encryption_migration_keeps_legacy_credentials_decryptable(self):
        migration = load_migration("20260908_encrypt_provider_configuration.py")

        with patch.dict(os.environ, PROVIDER_MIGRATION_TEST_ENVIRONMENT):
            legacy_credentials = migration._encrypt_credentials(
                migration._cipher(),
                {"consumer_key": "test-mpesa-consumer-key"},
            )
            legacy_value = legacy_credentials["consumer_key"]
            self.assertTrue(legacy_value.startswith("enc:v1:"))
            provider_service = ProviderManagementService(sessionmaker())
            self.assertEqual(
                provider_service._decrypt_value(legacy_value),
                "test-mpesa-consumer-key",
            )

    def test_auth_email_delivery_tracking_migration_round_trips(self):
        migration = load_migration("20261234_auth_email_delivery_tracking.py")
        self.assertEqual(migration.down_revision, "20261233_request_attachment_review")

        engine = sa.create_engine("sqlite://")
        try:
            with engine.begin() as connection:
                connection.execute(sa.text(
                    "CREATE TABLE email_notifications "
                    "(id VARCHAR(64) PRIMARY KEY, tenant_id VARCHAR(64), created_at DATETIME)"
                ))
                context = MigrationContext.configure(connection)
                with Operations.context(context):
                    migration.upgrade()

                columns = {
                    column["name"]
                    for column in sa.inspect(connection).get_columns("email_notifications")
                }
                self.assertTrue({
                    "provider",
                    "provider_message_id",
                    "delivery_status",
                    "correlation_id",
                    "provider_accepted_at",
                    "delivered_at",
                    "failed_at",
                    "delivery_updated_at",
                } <= columns)
                indexes = {
                    index["name"]: index
                    for index in sa.inspect(connection).get_indexes("email_notifications")
                }
                self.assertTrue(indexes["uq_email_notifications_provider_message_id"]["unique"])

                with Operations.context(context):
                    migration.downgrade()
                downgraded_columns = {
                    column["name"]
                    for column in sa.inspect(connection).get_columns("email_notifications")
                }
                self.assertNotIn("provider_message_id", downgraded_columns)
        finally:
            engine.dispose()

    def test_manual_match_association_migration_round_trips_and_protects_rows(self):
        from datetime import datetime, timezone

        migration = load_migration("20261237_manual_match_associations.py")
        self.assertEqual(migration.down_revision, "20261236_manual_match_proposals")

        metadata = sa.MetaData()
        sa.Table(
            "transactions",
            metadata,
            sa.Column("id", sa.String(64), primary_key=True),
            sa.Column("tenant_id", sa.String(128), nullable=False),
            sa.UniqueConstraint("tenant_id", "id"),
        )
        sa.Table(
            "expected_ledger_entries",
            metadata,
            sa.Column("id", sa.String(64), primary_key=True),
            sa.Column("tenant_id", sa.String(128), nullable=False),
        )
        sa.Table(
            "tenant_workflow_records",
            metadata,
            sa.Column("id", sa.String(64), primary_key=True),
            sa.Column("tenant_id", sa.String(128), nullable=False),
        )

        engine = sa.create_engine("sqlite://")
        try:
            with engine.begin() as connection:
                metadata.create_all(connection)
                context = MigrationContext.configure(connection)
                with Operations.context(context):
                    migration.upgrade()

                association_constraints = {
                    constraint["name"]
                    for constraint in sa.inspect(connection).get_unique_constraints(
                        "manual_match_associations"
                    )
                }
                self.assertTrue({
                    "uq_manual_match_association_tenant_transaction",
                    "uq_manual_match_association_tenant_ledger",
                    "uq_manual_match_association_tenant_proposal",
                } <= association_constraints)
                with Operations.context(context):
                    migration.downgrade()
                self.assertNotIn(
                    "manual_match_associations",
                    sa.inspect(connection).get_table_names(),
                )

                with Operations.context(context):
                    migration.upgrade()
                connection.execute(sa.text(
                    "INSERT INTO transactions (id, tenant_id) VALUES "
                    "('transaction-a', 'tenant-a')"
                ))
                connection.execute(sa.text(
                    "INSERT INTO expected_ledger_entries (id, tenant_id) VALUES "
                    "('ledger-a', 'tenant-a')"
                ))
                connection.execute(sa.text(
                    "INSERT INTO tenant_workflow_records (id, tenant_id) VALUES "
                    "('proposal-a', 'tenant-a')"
                ))
                connection.execute(
                    sa.text(
                        "INSERT INTO manual_match_associations "
                        "(id, tenant_id, proposal_id, transaction_id, "
                        "expected_ledger_entry_id, transaction_reference, "
                        "expected_reference, amount, currency, created_by, "
                        "reviewed_by, review_reason, created_at) VALUES "
                        "('association-a', 'tenant-a', 'proposal-a', "
                        "'transaction-a', 'ledger-a', 'tx-ref', 'ledger-ref', "
                        "'10.00', 'KES', 'creator-a', 'reviewer-a', 'reviewed', "
                        ":created_at)"
                    ),
                    {"created_at": datetime.now(timezone.utc)},
                )
                with self.assertRaisesRegex(RuntimeError, "associations exist"):
                    with Operations.context(context):
                        migration.downgrade()
        finally:
            engine.dispose()

    def test_phase2_runtime_reconciliation_is_the_alembic_head(self):
        migration = load_migration("20261227_add_missing_runtime_tables.py")
        self.assertEqual(
            migration.down_revision,
            "20261226_discrepancy_event_immutability",
        )

        engine = sa.create_engine("sqlite://")
        try:
            with engine.begin() as connection:
                context = MigrationContext.configure(connection)
                with Operations.context(context):
                    migration.upgrade()

                table_names = set(sa.inspect(connection).get_table_names())
                required = {
                    "communication_sms_devices",
                    "communication_conversations",
                    "communication_conversation_messages",
                    "escalation_rules",
                    "internal_records",
                    "on_call_rotations",
                    "quarantine_records",
                    "service_credential_records",
                    "tenant_limits",
                    "tenant_usage",
                    "webhook_deliveries",
                }
                self.assertTrue(required <= table_names)
        finally:
            engine.dispose()

    def test_alembic_heads_does_not_require_application_secrets(self):
        repository_root = Path(__file__).resolve().parents[2]
        environment = {
            "HOME": os.environ.get("HOME", ""),
            "PATH": os.environ.get("PATH", ""),
            "PYTHON_DOTENV_DISABLED": "1",
        }
        result = subprocess.run(
            [sys.executable, "-m", "alembic", "heads"],
            cwd=repository_root,
            env=environment,
            capture_output=True,
            check=False,
            text=True,
            timeout=30,
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        heads = [line.strip() for line in result.stdout.splitlines() if line.strip()]
        self.assertEqual(len(heads), 1)
        head_revision = heads[0].split()[0]
        migration_files = [
            path
            for path in (Path(__file__).resolve().parents[1] / "alembic" / "versions").glob("*.py")
            if path.name != "__init__.py"
        ]
        revisions = {
            load_migration(path.name).revision
            for path in migration_files
        }
        self.assertIn(head_revision, revisions)

    def test_mpesa_ingestion_scope_migration_disables_execution_without_deleting_history(self):
        migration = load_migration("20261208_mpesa_ingestion_only.py")
        self.assertEqual(migration.down_revision, "20261207_mpesa_operations")

        engine = sa.create_engine("sqlite://")
        try:
            with engine.begin() as connection:
                connection.execute(sa.text(
                    "CREATE TABLE mpesa_service_configurations ("
                    "id VARCHAR PRIMARY KEY, service_code VARCHAR NOT NULL, "
                    "requirement_status VARCHAR NOT NULL, configuration_status VARCHAR NOT NULL, "
                    "authorization_status VARCHAR NOT NULL, verification_status VARCHAR NOT NULL, "
                    "operational_status VARCHAR NOT NULL, enabled BOOLEAN NOT NULL, "
                    "detection_reason VARCHAR, updated_at DATETIME)"
                ))
                connection.execute(sa.text(
                    "INSERT INTO mpesa_service_configurations "
                    "(id, service_code, requirement_status, configuration_status, "
                    "authorization_status, verification_status, operational_status, enabled) "
                    "VALUES "
                    "('stk-1', 'STK_PUSH', 'DETECTED', 'CONFIGURED', 'VERIFIED', 'VERIFIED', 'ENABLED', true), "
                    "('b2c-1', 'B2C', 'DETECTED', 'CONFIGURED', 'VERIFIED', 'VERIFIED', 'ENABLED', true), "
                    "('b2b-1', 'B2B', 'DETECTED', 'CONFIGURED', 'VERIFIED', 'VERIFIED', 'ENABLED', true), "
                    "('reversal-1', 'REVERSAL', 'DETECTED', 'CONFIGURED', 'VERIFIED', 'VERIFIED', 'ENABLED', true), "
                    "('c2b-1', 'C2B', 'DETECTED', 'CONFIGURED', 'VERIFIED', 'VERIFIED', 'ENABLED', true)"
                ))
                context = MigrationContext.configure(connection)
                with Operations.context(context):
                    migration.upgrade()

                rows = {
                    row.id: row
                    for row in connection.execute(sa.text(
                        "SELECT id, service_code, requirement_status, configuration_status, "
                        "authorization_status, verification_status, operational_status, enabled, "
                        "detection_reason FROM mpesa_service_configurations"
                    ))
                }
                self.assertEqual(
                    set(rows), {"stk-1", "b2c-1", "b2b-1", "reversal-1", "c2b-1"}
                )
                for row_id in ("stk-1", "b2c-1", "b2b-1", "reversal-1"):
                    row = rows[row_id]
                    self.assertEqual(row.requirement_status, "NOT_DETECTED")
                    self.assertEqual(row.configuration_status, "NOT_DETECTED")
                    self.assertEqual(row.authorization_status, "NOT_DETECTED")
                    self.assertEqual(row.verification_status, "NOT_DETECTED")
                    self.assertEqual(row.operational_status, "DISABLED")
                    self.assertFalse(row.enabled)
                    self.assertIn("outside PesaGuard product scope", row.detection_reason)
                self.assertEqual(rows["c2b-1"].operational_status, "ENABLED")
                with Operations.context(context):
                    with self.assertRaisesRegex(RuntimeError, "intentionally irreversible"):
                        migration.downgrade()
        finally:
            engine.dispose()

    def test_discrepancy_event_immutability_migration_is_safe_without_postgres(self):
        migration = load_migration("20261226_discrepancy_event_immutability.py")
        self.assertEqual(migration.down_revision, "20261225_expected_ledger_imports")

        engine = sa.create_engine("sqlite://")
        try:
            with engine.begin() as connection:
                connection.execute(sa.text(
                    "CREATE TABLE discrepancy_events (id VARCHAR PRIMARY KEY)"
                ))
                context = MigrationContext.configure(connection)
                with Operations.context(context):
                    migration.upgrade()
                    migration.downgrade()
                self.assertIn(
                    "discrepancy_events",
                    sa.inspect(connection).get_table_names(),
                )
        finally:
            engine.dispose()

    def test_complete_customer_lifecycle_migration_round_trips(self):
        migration = load_migration("20261123_complete_customer_lifecycle.py")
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
        migration = load_migration("20261221_onboarding_provisioning_steps.py")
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

        migration = load_migration("20261208_expand_audit_outbox_id.py")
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
        base = load_migration("20260925_create_user_sessions.py")
        lifecycle = load_migration("20260925_harden_user_sessions.py")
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
        providers = load_migration("20261002_create_oidc_providers.py")
        encryption = load_migration("20261002_encrypt_oidc_client_secrets.py")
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
        provenance = load_migration("20261018_create_transaction_provenances.py")
        quality = load_migration("20261102_dq_measurement_semantics.py")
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

    def test_mpesa_callback_inbox_migration_preserves_callback_evidence(self):
        migration = load_migration("20261250_mpesa_callback_inbox.py")
        self.assertEqual(migration.down_revision, "20261249_provisioning_cycles")

        engine = sa.create_engine("sqlite://")
        try:
            with engine.begin() as connection:
                context = MigrationContext.configure(connection)
                with Operations.context(context):
                    migration.upgrade()

                columns = {
                    column["name"]
                    for column in sa.inspect(connection).get_columns(
                        "mpesa_callback_inbox_events"
                    )
                }
                self.assertTrue({
                    "tenant_id",
                    "organization_id",
                    "integration_id",
                    "payload_hash",
                    "payload_ciphertext",
                    "status",
                    "attempt_count",
                    "lease_expires_at",
                } <= columns)
                connection.execute(sa.text(
                    "INSERT INTO mpesa_callback_inbox_events "
                    "(id, tenant_id, environment, provider_account_scope, "
                    "provider_transaction_id, payload_hash, payload_ciphertext) "
                    "VALUES ('event-1', 'tenant-a', 'sandbox', 'sandbox:integration-a', "
                    "'TX-1', :payload_hash, 'encrypted-payload')"
                ), {"payload_hash": "a" * 64})
                with Operations.context(context):
                    with self.assertRaisesRegex(RuntimeError, "would delete it"):
                        migration.downgrade()
                self.assertEqual(
                    connection.execute(sa.text(
                        "SELECT count(*) FROM mpesa_callback_inbox_events"
                    )).scalar_one(),
                    1,
                )
        finally:
            engine.dispose()


if __name__ == "__main__":
    unittest.main()
