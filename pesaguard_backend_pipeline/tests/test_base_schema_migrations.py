import importlib.util
import json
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
    def test_public_contact_department_migrations_share_one_column(self):
        main_migration = load_migration("20261235_add_public_contact_department_id.py")
        local_migration = load_migration("20261283_public_contact_department.py")
        merge_migration = load_migration("20261284_merge_public_contact_heads.py")
        self.assertEqual(
            set(merge_migration.down_revision),
            {main_migration.revision, local_migration.revision},
        )

        for migrations in ((main_migration, local_migration), (local_migration, main_migration)):
            with self.subTest(first=migrations[0].revision):
                engine = sa.create_engine("sqlite://")
                try:
                    with engine.begin() as connection:
                        connection.execute(sa.text(
                            "CREATE TABLE public_contact_enquiries (id VARCHAR(64) PRIMARY KEY)"
                        ))
                        context = MigrationContext.configure(connection)
                        with Operations.context(context):
                            for migration in migrations:
                                migration.upgrade()
                        columns = {
                            column["name"]
                            for column in sa.inspect(connection).get_columns("public_contact_enquiries")
                        }
                        self.assertEqual(columns, {"id", "department_id"})

                        connection.execute(sa.text(
                            "INSERT INTO public_contact_enquiries (id, department_id) "
                            "VALUES ('contact-1', 'support')"
                        ))
                        with Operations.context(context):
                            for migration in migrations:
                                with self.assertRaisesRegex(RuntimeError, "would discard them"):
                                    migration.downgrade()
                        connection.execute(sa.text("DELETE FROM public_contact_enquiries"))
                        with Operations.context(context):
                            for migration in reversed(migrations):
                                migration.downgrade()
                        columns = {
                            column["name"]
                            for column in sa.inspect(connection).get_columns("public_contact_enquiries")
                        }
                        self.assertEqual(columns, {"id"})
                finally:
                    engine.dispose()

    def test_expected_payment_method_migration_round_trips_and_protects_data(self):
        migration = load_migration("20261282_expected_payment_method.py")
        self.assertEqual(
            migration.down_revision,
            "20261281_expected_ledger_timezone",
        )

        engine = sa.create_engine("sqlite://")
        try:
            with engine.begin() as connection:
                connection.execute(sa.text(
                    "CREATE TABLE expected_ledger_entries (id VARCHAR(64) PRIMARY KEY)"
                ))
                context = MigrationContext.configure(connection)
                with Operations.context(context):
                    migration.upgrade()

                columns = {
                    column["name"]
                    for column in sa.inspect(connection).get_columns(
                        "expected_ledger_entries"
                    )
                }
                self.assertIn("payment_method", columns)
                connection.execute(sa.text(
                    "INSERT INTO expected_ledger_entries (id, payment_method) "
                    "VALUES ('manual-payment', 'mpesa')"
                ))
                with Operations.context(context):
                    with self.assertRaisesRegex(RuntimeError, "metadata exists"):
                        migration.downgrade()
                connection.execute(sa.text(
                    "DELETE FROM expected_ledger_entries WHERE id = 'manual-payment'"
                ))
                with Operations.context(context):
                    migration.downgrade()
                downgraded = {
                    column["name"]
                    for column in sa.inspect(connection).get_columns(
                        "expected_ledger_entries"
                    )
                }
                self.assertNotIn("payment_method", downgraded)
        finally:
            engine.dispose()

    def test_expected_ledger_timezone_migration_round_trips_and_protects_snapshots(self):
        migration = load_migration("20261281_expected_ledger_timezone.py")
        self.assertEqual(
            migration.down_revision,
            "20261280_reconciliation_transaction_records",
        )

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
                self.assertIn("expected_at_timezone", columns)
                connection.execute(sa.text(
                    "INSERT INTO import_jobs (id, expected_at_timezone) "
                    "VALUES ('timezone-import', 'Africa/Nairobi')"
                ))
                with Operations.context(context):
                    with self.assertRaisesRegex(RuntimeError, "timezone snapshots exist"):
                        migration.downgrade()
                connection.execute(sa.text(
                    "DELETE FROM import_jobs WHERE id = 'timezone-import'"
                ))
                with Operations.context(context):
                    migration.downgrade()
                downgraded = {
                    column["name"]
                    for column in sa.inspect(connection).get_columns("import_jobs")
                }
                self.assertNotIn("expected_at_timezone", downgraded)
        finally:
            engine.dispose()

    def test_investigation_integrity_migration_backfills_only_verified_owners(self):
        migration = load_migration("20261273_investigation_exception_integrity.py")
        engine = sa.create_engine("sqlite://")
        try:
            with engine.begin() as connection:
                connection.execute(sa.text(
                    "CREATE TABLE organization_memberships ("
                    "tenant_id VARCHAR(128) NOT NULL, "
                    "organization_id VARCHAR(128) NOT NULL, "
                    "user_id VARCHAR(128) NOT NULL, active BOOLEAN NOT NULL, "
                    "UNIQUE (tenant_id, organization_id, user_id))"
                ))
                connection.execute(sa.text(
                    "CREATE TABLE tenant_workflow_records ("
                    "id VARCHAR(64) PRIMARY KEY, tenant_id VARCHAR(128) NOT NULL, "
                    "organization_id VARCHAR(128), domain VARCHAR(40) NOT NULL, "
                    "created_by VARCHAR(128) NOT NULL, payload JSON, "
                    "UNIQUE (tenant_id, id))"
                ))
                connection.execute(sa.text(
                    "CREATE TABLE transactions ("
                    "id VARCHAR(64) PRIMARY KEY, tenant_id VARCHAR(128) NOT NULL, "
                    "trans_id VARCHAR(128) NOT NULL, provider_account_id VARCHAR(128), "
                    "UNIQUE (tenant_id, id))"
                ))
                connection.execute(sa.text(
                    "CREATE TABLE discrepancies ("
                    "id VARCHAR(64) PRIMARY KEY, tenant_id VARCHAR(128) NOT NULL, "
                    "trans_id VARCHAR(128) NOT NULL, anomaly_type VARCHAR(64), details TEXT)"
                ))
                connection.execute(sa.text(
                    "INSERT INTO organization_memberships VALUES "
                    "('tenant-a', 'org-a', 'creator', 1), "
                    "('tenant-a', 'org-a', 'assignee', 1)"
                ))
                connection.execute(sa.text(
                    "INSERT INTO tenant_workflow_records VALUES "
                    "('unscoped', 'tenant-a', NULL, 'fraud_investigation', 'creator', '{}'), "
                    "('assigned', 'tenant-a', 'org-a', 'fraud_investigation', 'creator', "
                    "'{\"assigned_investigator_user_id\":\"assignee\",\"evidence\":[{\"id\":\"keep\"}]}')"
                ))
                connection.execute(sa.text(
                    "INSERT INTO transactions VALUES ('tx-1', 'tenant-a', 'TX-1', 'account-a')"
                ))
                connection.execute(sa.text(
                    "INSERT INTO discrepancies VALUES "
                    "('disc-1', 'tenant-a', 'TX-1', 'amount_mismatch', "
                    "'{\"provider_account_id\":\"account-a\"}')"
                ))
                context = MigrationContext.configure(connection)
                with Operations.context(context):
                    migration.upgrade()

                rows = connection.execute(sa.text(
                    "SELECT id, organization_id, owner_user_id "
                    "FROM tenant_workflow_records ORDER BY id"
                )).all()
                self.assertEqual(
                    rows,
                    [("assigned", "org-a", "assignee"), ("unscoped", "org-a", "creator")],
                )
                self.assertEqual(
                    connection.execute(sa.text(
                        "SELECT source_type, source_transaction_id "
                        "FROM discrepancies WHERE id = 'disc-1'"
                    )).one(),
                    ("transaction", "tx-1"),
                )
                with self.assertRaises(sa.exc.IntegrityError):
                    connection.execute(sa.text(
                        "UPDATE tenant_workflow_records SET payload = "
                        "'{\"evidence\":[]}' WHERE id = 'assigned'"
                    ))
                with self.assertRaises(sa.exc.IntegrityError):
                    connection.execute(sa.text(
                        "INSERT INTO discrepancies "
                        "(id, tenant_id, trans_id, anomaly_type, details, source_type, "
                        "source_transaction_id) VALUES "
                        "('bad-disc', 'tenant-a', 'WRONG', 'amount_mismatch', '{}', "
                        "'transaction', 'tx-1')"
                    ))
                connection.execute(sa.text(
                    "UPDATE tenant_workflow_records SET payload = "
                    "'{\"evidence\":[{\"id\":\"keep\"},{\"id\":\"added\"}]}' "
                    "WHERE id = 'assigned'"
                ))
                with self.assertRaises(sa.exc.IntegrityError):
                    connection.execute(sa.text(
                        "INSERT INTO tenant_workflow_records "
                        "(id, tenant_id, organization_id, domain, created_by, payload, owner_user_id) "
                        "VALUES ('invalid', 'tenant-a', NULL, 'fraud_investigation', 'creator', '{}', NULL)"
                    ))
                with Operations.context(context):
                    migration.downgrade()
        finally:
            engine.dispose()

    def test_investigation_integrity_migration_fails_on_ambiguous_owner_evidence(self):
        migration = load_migration("20261273_investigation_exception_integrity.py")
        engine = sa.create_engine("sqlite://")
        try:
            with self.assertRaisesRegex(RuntimeError, "active membership evidence"):
                with engine.begin() as connection:
                    connection.execute(sa.text(
                        "CREATE TABLE organization_memberships ("
                        "tenant_id VARCHAR(128), organization_id VARCHAR(128), "
                        "user_id VARCHAR(128), active BOOLEAN, "
                        "UNIQUE (tenant_id, organization_id, user_id))"
                    ))
                    connection.execute(sa.text(
                        "CREATE TABLE tenant_workflow_records ("
                        "id VARCHAR(64) PRIMARY KEY, tenant_id VARCHAR(128), "
                        "organization_id VARCHAR(128), domain VARCHAR(40), "
                        "created_by VARCHAR(128), payload JSON, UNIQUE (tenant_id, id))"
                    ))
                    connection.execute(sa.text(
                        "CREATE TABLE transactions ("
                        "id VARCHAR(64) PRIMARY KEY, tenant_id VARCHAR(128), "
                        "trans_id VARCHAR(128), provider_account_id VARCHAR(128), "
                        "UNIQUE (tenant_id, id))"
                    ))
                    connection.execute(sa.text(
                        "CREATE TABLE discrepancies ("
                        "id VARCHAR(64) PRIMARY KEY, tenant_id VARCHAR(128), "
                        "trans_id VARCHAR(128), anomaly_type VARCHAR(64), details TEXT)"
                    ))
                    connection.execute(sa.text(
                        "INSERT INTO tenant_workflow_records VALUES "
                        "('unresolved', 'tenant-a', NULL, 'fraud_investigation', 'missing-owner', '{}')"
                    ))
                    context = MigrationContext.configure(connection)
                    with Operations.context(context):
                        migration.upgrade()
        finally:
            engine.dispose()

    def test_access_request_lifecycle_migration_adds_expiry_and_terminal_states(self):
        migration = load_migration("20261265_access_request_lifecycle.py")
        engine = sa.create_engine("sqlite://")
        try:
            with engine.begin() as connection:
                connection.execute(sa.text(
                    "CREATE TABLE assisted_onboarding_requests ("
                    "id VARCHAR(64) PRIMARY KEY, status VARCHAR(32) NOT NULL, "
                    "updated_at DATETIME, "
                    "CONSTRAINT ck_assisted_request_status CHECK (status IN ("
                    "'RECEIVED','CONTACT_PENDING','CONTACTED','IN_PROGRESS','ON_HOLD',"
                    "'APPROVED','REJECTED','CONVERTED_TO_CASE','FULFILLED','CLOSED',"
                    "'DUPLICATE','SPAM')))"
                ))
                context = MigrationContext.configure(connection)
                with Operations.context(context):
                    migration.upgrade()
                connection.execute(sa.text(
                    "INSERT INTO assisted_onboarding_requests (id, status) VALUES "
                    "('cancelled', 'CANCELLED'), ('expired', 'EXPIRED')"
                ))
                self.assertEqual(connection.execute(sa.text(
                    "SELECT COUNT(expired_at) FROM assisted_onboarding_requests"
                )).scalar_one(), 0)
                with Operations.context(context), self.assertRaisesRegex(
                    RuntimeError,
                    "cancelled or expired requests exist",
                ):
                    migration.downgrade()
                connection.execute(sa.text("DELETE FROM assisted_onboarding_requests"))
                with Operations.context(context):
                    migration.downgrade()
                self.assertNotIn(
                    "expired_at",
                    {column[1] for column in connection.execute(sa.text(
                        "PRAGMA table_info(assisted_onboarding_requests)"
                    ))},
                )
        finally:
            engine.dispose()

    def test_four_role_migration_canonicalizes_data_and_invalidates_account_claims(self):
        migration = load_migration("20261260_canonical_four_roles.py")
        self.assertEqual(migration.down_revision, "20261259_google_invitation_signup")

        engine = sa.create_engine("sqlite://")
        try:
            with engine.begin() as connection:
                connection.execute(sa.text(
                    "CREATE TABLE user_accounts ("
                    "id VARCHAR(64) PRIMARY KEY, roles JSON NOT NULL, permissions JSON NOT NULL, "
                    "authorization_version INTEGER NOT NULL)"
                ))
                connection.execute(sa.text(
                    "CREATE TABLE organization_memberships (id VARCHAR(64) PRIMARY KEY, role VARCHAR(32) NOT NULL)"
                ))
                connection.execute(sa.text(
                    "CREATE TABLE api_key_records (id VARCHAR(64) PRIMARY KEY, "
                    "role VARCHAR(32) NOT NULL DEFAULT 'read-only')"
                ))
                connection.execute(sa.text(
                    "CREATE TABLE organization_invitations ("
                    "id VARCHAR(64) PRIMARY KEY, role VARCHAR(32) NOT NULL, "
                    "CONSTRAINT ck_org_invitations_role CHECK (role IN ('admin','finance','read-only','analyst','auditor')))"
                ))
                connection.execute(sa.text(
                    "CREATE TABLE iam_roles ("
                    "id VARCHAR(64) PRIMARY KEY, tenant_id VARCHAR(64) NOT NULL, "
                    "name VARCHAR(128) NOT NULL, managed BOOLEAN NOT NULL, status VARCHAR(32) NOT NULL)"
                ))
                connection.execute(sa.text(
                    "INSERT INTO user_accounts VALUES "
                    "('owner', '[\"admin\"]', '[\"manage:all_tenants\"]', 2), "
                    "('finance', '[\"finance\"]', '[\"write:settings\"]', 4), "
                    "('unknown', '[\"legacy-unknown\"]', '[\"manage:users\"]', 1)"
                ))
                connection.execute(sa.text("INSERT INTO organization_memberships VALUES ('member', 'read-only')"))
                connection.execute(sa.text("INSERT INTO api_key_records VALUES ('key', 'admin')"))
                connection.execute(sa.text("INSERT INTO organization_invitations VALUES ('invite', 'admin')"))
                connection.execute(sa.text(
                    "INSERT INTO iam_roles VALUES "
                    "('builtin-finance', 'tenant-1', 'builtin:finance', 1, 'active'), "
                    "('custom', 'tenant-1', 'Treasury Lead', 0, 'active'), "
                    "('platform-role', 'tenant-1', 'builtin:platform-admin', 1, 'active')"
                ))

                context = MigrationContext.configure(connection)
                with Operations.context(context):
                    migration.upgrade()

                accounts = connection.execute(sa.text(
                    "SELECT id, roles, permissions, authorization_version FROM user_accounts ORDER BY id"
                )).mappings().all()
                self.assertEqual([json.loads(row["roles"]) for row in accounts], [["analyst"], ["owner"], ["auditor"]])
                self.assertTrue(all(json.loads(row["permissions"]) == [] for row in accounts))
                self.assertEqual([row["authorization_version"] for row in accounts], [5, 3, 2])
                self.assertEqual(connection.execute(sa.text(
                    "SELECT role FROM organization_memberships WHERE id='member'"
                )).scalar_one(), "auditor")
                self.assertEqual(connection.execute(sa.text(
                    "SELECT role FROM api_key_records WHERE id='key'"
                )).scalar_one(), "owner")
                connection.execute(sa.text("INSERT INTO api_key_records (id) VALUES ('defaulted')"))
                self.assertEqual(connection.execute(sa.text(
                    "SELECT role FROM api_key_records WHERE id='defaulted'"
                )).scalar_one(), "auditor")
                self.assertEqual(connection.execute(sa.text(
                    "SELECT role FROM organization_invitations WHERE id='invite'"
                )).scalar_one(), "owner")
                migrated_iam_roles = connection.execute(sa.text(
                    "SELECT id, name, managed, status FROM iam_roles ORDER BY id"
                )).mappings().all()
                self.assertEqual(
                    [(row["name"], bool(row["managed"]), row["status"]) for row in migrated_iam_roles],
                    [("builtin:analyst", True, "active"),
                     ("retired:custom", False, "disabled"),
                     ("retired:platform-role", False, "disabled")],
                )
                with self.assertRaises(sa.exc.IntegrityError):
                    connection.execute(sa.text(
                        "INSERT INTO organization_invitations VALUES ('invalid', 'super-admin')"
                    ))
                with self.assertRaises(sa.exc.IntegrityError):
                    connection.execute(sa.text(
                        "INSERT INTO organization_memberships VALUES ('invalid', 'super-admin')"
                    ))
                with self.assertRaises(sa.exc.IntegrityError):
                    connection.execute(sa.text(
                        "INSERT INTO api_key_records VALUES ('invalid', 'super-admin')"
                    ))
        finally:
            engine.dispose()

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

    def test_import_worker_lease_migration_preserves_existing_jobs(self):
        migration = load_migration("20261275_import_worker_leases.py")
        self.assertEqual(migration.down_revision, "20261274_expired_report_runs")

        engine = sa.create_engine("sqlite://")
        try:
            with engine.begin() as connection:
                connection.execute(sa.text(
                    "CREATE TABLE import_jobs (id VARCHAR(64) PRIMARY KEY, status VARCHAR(16))"
                ))
                connection.execute(sa.text(
                    "INSERT INTO import_jobs (id, status) VALUES ('existing-import', 'running')"
                ))
                context = MigrationContext.configure(connection)
                with Operations.context(context):
                    migration.upgrade()

                columns = {
                    column["name"]
                    for column in sa.inspect(connection).get_columns("import_jobs")
                }
                self.assertIn("last_heartbeat_at", columns)
                self.assertIn("worker_id", columns)
                indexes = {
                    index["name"]
                    for index in sa.inspect(connection).get_indexes("import_jobs")
                }
                self.assertIn("ix_import_jobs_status_heartbeat", indexes)
                existing = connection.execute(sa.text(
                    "SELECT status, last_heartbeat_at, worker_id FROM import_jobs "
                    "WHERE id = 'existing-import'"
                )).one()
                self.assertEqual(existing.status, "running")
                self.assertIsNone(existing.last_heartbeat_at)
                self.assertIsNone(existing.worker_id)
                with Operations.context(context):
                    migration.downgrade()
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

    def test_organization_invitation_role_migration_allows_analyst_and_auditor(self):
        migration = load_migration("20261257_expand_org_invitation_roles.py")
        self.assertEqual(
            migration.down_revision,
            "20261256_scope_user_account_canonical_email",
        )

        engine = sa.create_engine("sqlite://")
        try:
            with engine.begin() as connection:
                connection.execute(sa.text(
                    "CREATE TABLE organization_invitations ("
                    "id VARCHAR(64) PRIMARY KEY, "
                    "role VARCHAR NOT NULL CONSTRAINT ck_org_invitations_role "
                    "CHECK (role IN ('admin', 'finance', 'read-only')))"
                ))
                context = MigrationContext.configure(connection)
                with Operations.context(context):
                    migration.upgrade()

                role_check = next(
                    constraint["sqltext"]
                    for constraint in sa.inspect(connection).get_check_constraints(
                        "organization_invitations",
                    )
                    if constraint["name"] == "ck_org_invitations_role"
                )
                self.assertIn("analyst", role_check)
                self.assertIn("auditor", role_check)

                connection.execute(sa.text(
                    "INSERT INTO organization_invitations (id, role) VALUES "
                    "('analyst-invite', 'analyst'), ('auditor-invite', 'auditor')"
                ))
                with Operations.context(context):
                    with self.assertRaisesRegex(RuntimeError, "Analyst or Auditor invitations exist"):
                        migration.downgrade()

                connection.execute(sa.text(
                    "DELETE FROM organization_invitations WHERE id IN "
                    "('analyst-invite', 'auditor-invite')"
                ))
                with Operations.context(context):
                    migration.downgrade()
                downgraded_check = next(
                    constraint["sqltext"]
                    for constraint in sa.inspect(connection).get_check_constraints(
                        "organization_invitations",
                    )
                    if constraint["name"] == "ck_org_invitations_role"
                )
                self.assertNotIn("analyst", downgraded_check)
                self.assertNotIn("auditor", downgraded_check)
        finally:
            engine.dispose()

    def test_organization_invitation_recipient_name_migration_round_trips(self):
        migration = load_migration("20261258_org_invitation_recipient_name.py")
        self.assertEqual(
            migration.down_revision,
            "20261257_expand_org_invitation_roles",
        )

        engine = sa.create_engine("sqlite://")
        try:
            with engine.begin() as connection:
                connection.execute(sa.text(
                    "CREATE TABLE organization_invitations (id VARCHAR(64) PRIMARY KEY)"
                ))
                context = MigrationContext.configure(connection)
                with Operations.context(context):
                    migration.upgrade()

                columns = {
                    column["name"]
                    for column in sa.inspect(connection).get_columns("organization_invitations")
                }
                self.assertIn("invitee_name", columns)

                with Operations.context(context):
                    migration.downgrade()
                downgraded_columns = {
                    column["name"]
                    for column in sa.inspect(connection).get_columns("organization_invitations")
                }
                self.assertNotIn("invitee_name", downgraded_columns)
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
