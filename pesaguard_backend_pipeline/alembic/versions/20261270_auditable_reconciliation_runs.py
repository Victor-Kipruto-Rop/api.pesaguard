"""Persist run-specific outcomes and protect completed reconciliation evidence."""

from alembic import op
import sqlalchemy as sa


revision = "20261270_auditable_reconciliation_runs"
down_revision = "20261269_transaction_organization_integrity"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    legacy_runs = bind.execute(sa.text(
        "SELECT id, tenant_id, created_by, payload FROM tenant_workflow_records "
        "WHERE domain = 'reconciliation_run' AND organization_id IS NULL"
    )).mappings().all()
    for legacy_run in legacy_runs:
        payload = legacy_run["payload"]
        if isinstance(payload, str):
            import json
            try:
                payload = json.loads(payload)
            except (TypeError, ValueError):
                payload = {}
        schedule_id = payload.get("schedule_id") if isinstance(payload, dict) else None
        organization_id = None
        if isinstance(schedule_id, str) and schedule_id:
            organization_id = bind.execute(sa.text(
                "SELECT organization_id FROM tenant_workflow_records "
                "WHERE id = :schedule_id AND tenant_id = :tenant_id "
                "AND domain = 'scheduled_reconciliation'"
            ), {"schedule_id": schedule_id, "tenant_id": legacy_run["tenant_id"]}).scalar_one_or_none()
        if not organization_id:
            organization_id = bind.execute(sa.text(
                "SELECT MIN(organization_id) FROM organization_memberships "
                "WHERE tenant_id = :tenant_id AND user_id = :user_id AND active IS TRUE "
                "GROUP BY tenant_id, user_id HAVING COUNT(DISTINCT organization_id) = 1"
            ), {"tenant_id": legacy_run["tenant_id"], "user_id": legacy_run["created_by"]}).scalar_one_or_none()
        if organization_id:
            bind.execute(sa.text(
                "UPDATE tenant_workflow_records SET organization_id = :organization_id "
                "WHERE id = :run_id AND tenant_id = :tenant_id"
            ), {"organization_id": organization_id, "run_id": legacy_run["id"], "tenant_id": legacy_run["tenant_id"]})

    op.execute(sa.text("""
        UPDATE tenant_workflow_records
        SET organization_id = (
            SELECT MIN(m.organization_id)
            FROM organization_memberships AS m
            WHERE m.tenant_id = tenant_workflow_records.tenant_id
              AND m.user_id = tenant_workflow_records.created_by
              AND m.active IS TRUE
            GROUP BY m.tenant_id, m.user_id
            HAVING COUNT(DISTINCT m.organization_id) = 1
        )
        WHERE domain = 'reconciliation_run' AND organization_id IS NULL
    """))
    unresolved = op.get_bind().execute(sa.text(
        "SELECT COUNT(*) FROM tenant_workflow_records "
        "WHERE domain = 'reconciliation_run' AND (organization_id IS NULL OR organization_id = '')"
    )).scalar_one()
    if unresolved:
        raise RuntimeError(
            "Cannot enforce organization scope: "
            f"{unresolved} existing reconciliation runs have no unambiguous organization membership."
        )
    with op.batch_alter_table("tenant_workflow_records") as batch:
        batch.create_check_constraint(
            "ck_reconciliation_run_organization_required",
            "domain <> 'reconciliation_run' OR (organization_id IS NOT NULL AND organization_id <> '')",
        )

    # The earlier constraint accidentally prohibited the same source row from
    # participating in a later, distinct reconciliation run.
    with op.batch_alter_table("reconciliation_batch_run_items") as batch:
        batch.drop_constraint("uq_reconciliation_run_item_transaction", type_="unique")

    with op.batch_alter_table("reconciliation_matches") as batch:
        batch.drop_constraint("uq_reconciliation_matches_transaction", type_="unique")
        batch.drop_constraint("ck_reconciliation_matches_status", type_="check")
        batch.add_column(sa.Column("reconciliation_run_id", sa.String(length=64), nullable=True))
        batch.create_foreign_key(
            "fk_reconciliation_match_run_tenant",
            "tenant_workflow_records",
            ["tenant_id", "reconciliation_run_id"],
            ["tenant_id", "id"],
            ondelete="RESTRICT",
        )
        batch.create_unique_constraint(
            "uq_reconciliation_matches_run_transaction",
            ["tenant_id", "reconciliation_run_id", "transaction_id"],
        )
        batch.create_check_constraint(
            "ck_reconciliation_matches_status",
            "status IN ('MATCHED','UNMATCHED','PARTIAL','MISMATCH','DUPLICATE','PENDING','EXCEPTION','AMBIGUOUS')",
        )
    with op.batch_alter_table("reconciliation_ground_truth") as batch:
        batch.drop_constraint("ck_ground_truth_expected_status", type_="check")
        batch.drop_constraint("ck_ground_truth_actual_status", type_="check")
        batch.create_check_constraint(
            "ck_ground_truth_expected_status",
            "expected_status IN ('MATCHED','UNMATCHED','PARTIAL','MISMATCH','DUPLICATE','PENDING','EXCEPTION','AMBIGUOUS')",
        )
        batch.create_check_constraint(
            "ck_ground_truth_actual_status",
            "actual_status IS NULL OR actual_status IN ('MATCHED','UNMATCHED','PARTIAL','MISMATCH','DUPLICATE','PENDING','EXCEPTION','AMBIGUOUS')",
        )
    op.create_index(
        "uq_reconciliation_matches_global_transaction",
        "reconciliation_matches",
        ["tenant_id", "transaction_id"],
        unique=True,
        postgresql_where=sa.text("reconciliation_run_id IS NULL"),
        sqlite_where=sa.text("reconciliation_run_id IS NULL"),
    )

    dialect = op.get_bind().dialect.name
    if dialect == "sqlite":
        op.execute(sa.text("""
            CREATE TRIGGER trg_reconciliation_matches_append_only_update
            BEFORE UPDATE ON reconciliation_matches
            BEGIN SELECT RAISE(ABORT, 'reconciliation results are append-only'); END
        """))
        op.execute(sa.text("""
            CREATE TRIGGER trg_reconciliation_matches_append_only_delete
            BEFORE DELETE ON reconciliation_matches
            BEGIN SELECT RAISE(ABORT, 'reconciliation results are append-only'); END
        """))
        op.execute(sa.text("""
            CREATE TRIGGER trg_reconciliation_completed_run_immutable
            BEFORE UPDATE ON tenant_workflow_records
            WHEN OLD.domain = 'reconciliation_run' AND OLD.status = 'completed'
            BEGIN SELECT RAISE(ABORT, 'completed reconciliation runs are immutable'); END
        """))
        op.execute(sa.text("""
            CREATE TRIGGER trg_reconciliation_completed_run_immutable_delete
            BEFORE DELETE ON tenant_workflow_records
            WHEN OLD.domain = 'reconciliation_run' AND OLD.status = 'completed'
            BEGIN SELECT RAISE(ABORT, 'completed reconciliation runs are immutable'); END
        """))
        op.execute(sa.text("""
            CREATE TRIGGER trg_reconciliation_run_items_no_delete
            BEFORE DELETE ON reconciliation_batch_run_items
            BEGIN SELECT RAISE(ABORT, 'reconciliation input snapshots are immutable'); END
        """))
        op.execute(sa.text("""
            CREATE TRIGGER trg_reconciliation_run_item_identity_immutable
            BEFORE UPDATE OF tenant_id, run_id, transaction_id ON reconciliation_batch_run_items
            BEGIN SELECT RAISE(ABORT, 'reconciliation input snapshot identity is immutable'); END
        """))
    elif dialect == "postgresql":
        op.execute(sa.text("""
            CREATE OR REPLACE FUNCTION pesaguard_reject_reconciliation_result_mutation()
            RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RAISE EXCEPTION 'reconciliation results are append-only'; END;
            $$
        """))
        op.execute(sa.text("""
            CREATE TRIGGER trg_reconciliation_matches_append_only
            BEFORE UPDATE OR DELETE ON reconciliation_matches FOR EACH ROW
            EXECUTE FUNCTION pesaguard_reject_reconciliation_result_mutation()
        """))
        op.execute(sa.text("""
            CREATE OR REPLACE FUNCTION pesaguard_reject_completed_reconciliation_mutation()
            RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF OLD.domain = 'reconciliation_run' AND OLD.status = 'completed' THEN
                    RAISE EXCEPTION 'completed reconciliation runs are immutable';
                END IF;
                IF TG_OP = 'DELETE' THEN
                    RETURN OLD;
                END IF;
                RETURN NEW;
            END;
            $$
        """))
        op.execute(sa.text("""
            CREATE TRIGGER trg_reconciliation_completed_run_immutable
            BEFORE UPDATE OR DELETE ON tenant_workflow_records FOR EACH ROW
            EXECUTE FUNCTION pesaguard_reject_completed_reconciliation_mutation()
        """))
        op.execute(sa.text("""
            CREATE OR REPLACE FUNCTION pesaguard_reject_reconciliation_snapshot_mutation()
            RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF TG_OP = 'DELETE' THEN
                    RAISE EXCEPTION 'reconciliation input snapshots are immutable';
                END IF;
                IF ROW(OLD.tenant_id, OLD.run_id, OLD.transaction_id) IS DISTINCT FROM
                   ROW(NEW.tenant_id, NEW.run_id, NEW.transaction_id) THEN
                    RAISE EXCEPTION 'reconciliation input snapshot identity is immutable';
                END IF;
                RETURN NEW;
            END;
            $$
        """))
        op.execute(sa.text("""
            CREATE TRIGGER trg_reconciliation_run_item_identity_immutable
            BEFORE UPDATE OR DELETE ON reconciliation_batch_run_items FOR EACH ROW
            EXECUTE FUNCTION pesaguard_reject_reconciliation_snapshot_mutation()
        """))
    else:
        raise RuntimeError(f"Unsupported migration database dialect: {dialect}")


def downgrade() -> None:
    dialect = op.get_bind().dialect.name
    if dialect == "sqlite":
        for name in (
            "trg_reconciliation_matches_append_only_update",
            "trg_reconciliation_matches_append_only_delete",
            "trg_reconciliation_completed_run_immutable",
            "trg_reconciliation_completed_run_immutable_delete",
            "trg_reconciliation_run_items_no_delete",
            "trg_reconciliation_run_item_identity_immutable",
        ):
            op.execute(sa.text(f"DROP TRIGGER {name}"))
    elif dialect == "postgresql":
        op.execute(sa.text("DROP TRIGGER trg_reconciliation_matches_append_only ON reconciliation_matches"))
        op.execute(sa.text("DROP FUNCTION pesaguard_reject_reconciliation_result_mutation()"))
        op.execute(sa.text("DROP TRIGGER trg_reconciliation_completed_run_immutable ON tenant_workflow_records"))
        op.execute(sa.text("DROP FUNCTION pesaguard_reject_completed_reconciliation_mutation()"))
        op.execute(sa.text("DROP TRIGGER trg_reconciliation_run_item_identity_immutable ON reconciliation_batch_run_items"))
        op.execute(sa.text("DROP FUNCTION pesaguard_reject_reconciliation_snapshot_mutation()"))
    else:
        raise RuntimeError(f"Unsupported migration database dialect: {dialect}")

    op.drop_index("uq_reconciliation_matches_global_transaction", table_name="reconciliation_matches")
    with op.batch_alter_table("tenant_workflow_records") as batch:
        batch.drop_constraint("ck_reconciliation_run_organization_required", type_="check")
    with op.batch_alter_table("reconciliation_matches") as batch:
        batch.drop_constraint("uq_reconciliation_matches_run_transaction", type_="unique")
        batch.drop_constraint("fk_reconciliation_match_run_tenant", type_="foreignkey")
        batch.drop_constraint("ck_reconciliation_matches_status", type_="check")
        batch.drop_column("reconciliation_run_id")
        batch.create_unique_constraint(
            "uq_reconciliation_matches_transaction", ["tenant_id", "transaction_id"]
        )
        batch.create_check_constraint(
            "ck_reconciliation_matches_status",
            "status IN ('MATCHED','UNMATCHED','PARTIAL','MISMATCH','DUPLICATE','PENDING','EXCEPTION')",
        )
    with op.batch_alter_table("reconciliation_ground_truth") as batch:
        batch.drop_constraint("ck_ground_truth_expected_status", type_="check")
        batch.drop_constraint("ck_ground_truth_actual_status", type_="check")
        batch.create_check_constraint(
            "ck_ground_truth_expected_status",
            "expected_status IN ('MATCHED','UNMATCHED','PARTIAL','MISMATCH','DUPLICATE','PENDING','EXCEPTION')",
        )
        batch.create_check_constraint(
            "ck_ground_truth_actual_status",
            "actual_status IS NULL OR actual_status IN ('MATCHED','UNMATCHED','PARTIAL','MISMATCH','DUPLICATE','PENDING','EXCEPTION')",
        )
    with op.batch_alter_table("reconciliation_batch_run_items") as batch:
        batch.create_unique_constraint(
            "uq_reconciliation_run_item_transaction", ["tenant_id", "transaction_id"]
        )
