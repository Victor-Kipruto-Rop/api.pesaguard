"""Require organization-owned investigations and explicit active owners."""

import json

from alembic import op
import sqlalchemy as sa


revision = "20261273_investigation_exception_integrity"
down_revision = (
    "20261272_data_quality_review_and_rule_versions",
    "20261272_expected_payment_controls",
)
branch_labels = None
depends_on = None


def _active_memberships(bind, tenant_id, user_id, organization_id=None):
    query = sa.text(
        "SELECT organization_id FROM organization_memberships "
        "WHERE tenant_id = :tenant_id AND user_id = :user_id AND active IS TRUE "
        "AND (:organization_id IS NULL OR organization_id = :organization_id)"
    )
    return {
        row[0]
        for row in bind.execute(query, {
            "tenant_id": tenant_id,
            "user_id": user_id,
            "organization_id": organization_id,
        })
    }


def upgrade():
    bind = op.get_bind()
    op.add_column(
        "tenant_workflow_records",
        sa.Column("owner_user_id", sa.String(length=128), nullable=True),
    )
    investigations = bind.execute(sa.text(
        "SELECT id, tenant_id, organization_id, created_by, payload "
        "FROM tenant_workflow_records WHERE domain = 'fraud_investigation'"
    )).mappings()
    unresolved = []
    for record in investigations:
        tenant_id = record["tenant_id"]
        organization_id = record["organization_id"]
        payload = record["payload"]
        if isinstance(payload, str):
            try:
                payload = json.loads(payload)
            except (TypeError, ValueError):
                payload = {}
        payload = payload if isinstance(payload, dict) else {}
        creator_id = record["created_by"]
        if not organization_id:
            creator_organizations = _active_memberships(bind, tenant_id, creator_id)
            if len(creator_organizations) != 1:
                unresolved.append(record["id"])
                continue
            organization_id = next(iter(creator_organizations))

        assigned_user_id = payload.get("assigned_investigator_user_id")
        owner_user_id = assigned_user_id or creator_id
        if organization_id not in _active_memberships(
            bind, tenant_id, owner_user_id, organization_id
        ):
            if assigned_user_id:
                unresolved.append(record["id"])
                continue
            owner_memberships = _active_memberships(
                bind, tenant_id, creator_id, organization_id
            )
            if len(owner_memberships) != 1:
                unresolved.append(record["id"])
                continue
            owner_user_id = creator_id

        bind.execute(
            sa.text(
                "UPDATE tenant_workflow_records "
                "SET organization_id = :organization_id, owner_user_id = :owner_user_id "
                "WHERE id = :record_id"
            ),
            {
                "organization_id": organization_id,
                "owner_user_id": owner_user_id,
                "record_id": record["id"],
            },
        )

    if unresolved:
        raise RuntimeError(
            "Investigation organization/owner backfill is incomplete for "
            f"{len(unresolved)} records. Resolve active membership evidence before upgrading."
        )

    evidence_rows = bind.execute(sa.text(
        "SELECT COUNT(*) FROM tenant_workflow_records "
        "WHERE domain = 'fraud_investigation' AND payload IS NOT NULL"
    )).scalar_one()
    invalid_ids = []
    if evidence_rows:
        rows = bind.execute(sa.text(
            "SELECT id, payload FROM tenant_workflow_records "
            "WHERE domain = 'fraud_investigation' AND payload IS NOT NULL"
        )).mappings()
        for row in rows:
            payload = row["payload"]
            if isinstance(payload, str):
                try:
                    payload = json.loads(payload)
                except (TypeError, ValueError):
                    payload = None
            if not isinstance(payload, dict) or (
                "evidence" in payload and not isinstance(payload["evidence"], list)
            ):
                invalid_ids.append(row["id"])
    if invalid_ids:
        raise RuntimeError(
            "Investigation evidence backfill is invalid for "
            f"{len(invalid_ids)} records; repair malformed evidence before upgrading."
        )

    op.add_column(
        "discrepancies",
        sa.Column("source_type", sa.String(length=16), nullable=True),
    )
    op.add_column(
        "discrepancies",
        sa.Column("source_transaction_id", sa.String(length=64), nullable=True),
    )
    op.add_column(
        "discrepancies",
        sa.Column("source_reconciliation_run_id", sa.String(length=64), nullable=True),
    )
    discrepancies = bind.execute(sa.text(
        "SELECT id, tenant_id, trans_id, anomaly_type, details "
        "FROM discrepancies"
    )).mappings()
    unresolved_discrepancies = []
    for discrepancy in discrepancies:
        details = discrepancy["details"]
        if isinstance(details, str):
            try:
                details = json.loads(details)
            except (TypeError, ValueError):
                details = {}
        details = details if isinstance(details, dict) else {}
        anomaly_type = str(discrepancy["anomaly_type"] or "")
        discrepancy_id = str(discrepancy["id"] or "")
        if (
            anomaly_type in {"webhook_delivery_failure", "queue_backlog"}
            or discrepancy_id.startswith("alert-")
        ):
            source_type = "operational"
            source_transaction_id = None
            source_reconciliation_run_id = None
        else:
            source_transaction_id = None
            source_reconciliation_run_id = None
            run_id = details.get("reconciliation_run_id") or details.get("run_id")
            if isinstance(run_id, str) and run_id.strip():
                linked_run = bind.execute(
                    sa.text(
                        "SELECT id FROM tenant_workflow_records "
                        "WHERE tenant_id = :tenant_id AND id = :run_id "
                        "AND domain = 'reconciliation_run'"
                    ),
                    {"tenant_id": discrepancy["tenant_id"], "run_id": run_id.strip()},
                ).first()
                if linked_run is not None:
                    source_type = "reconciliation"
                    source_reconciliation_run_id = linked_run[0]
            if source_reconciliation_run_id is None:
                transaction_query = (
                    "SELECT id, provider_account_id FROM transactions "
                    "WHERE tenant_id = :tenant_id AND trans_id = :trans_id"
                )
                transaction_parameters = {
                    "tenant_id": discrepancy["tenant_id"],
                    "trans_id": discrepancy["trans_id"],
                }
                account_id = details.get("provider_account_id") or details.get("business_short_code")
                if isinstance(account_id, str) and account_id.strip():
                    transaction_query += " AND provider_account_id = :provider_account_id"
                    transaction_parameters["provider_account_id"] = account_id.strip()
                matches = bind.execute(
                    sa.text(transaction_query),
                    transaction_parameters,
                ).all()
                if len(matches) == 1:
                    source_type = "transaction"
                    source_transaction_id = matches[0][0]
                else:
                    unresolved_discrepancies.append(discrepancy_id)
                    continue
        bind.execute(
            sa.text(
                "UPDATE discrepancies SET source_type = :source_type, "
                "source_transaction_id = :source_transaction_id, "
                "source_reconciliation_run_id = :source_reconciliation_run_id "
                "WHERE id = :discrepancy_id"
            ),
            {
                "source_type": source_type,
                "source_transaction_id": source_transaction_id,
                "source_reconciliation_run_id": source_reconciliation_run_id,
                "discrepancy_id": discrepancy_id,
            },
        )

    if unresolved_discrepancies:
        raise RuntimeError(
            "Discrepancy source backfill is incomplete for "
            f"{len(unresolved_discrepancies)} records. Link each exception to an existing "
            "transaction or reconciliation run, or classify it as an operational alert."
        )

    with op.batch_alter_table("tenant_workflow_records") as batch:
        batch.create_foreign_key(
            "fk_workflow_investigation_owner_membership",
            "organization_memberships",
            ["tenant_id", "organization_id", "owner_user_id"],
            ["tenant_id", "organization_id", "user_id"],
            ondelete="RESTRICT",
        )
        batch.create_check_constraint(
            "ck_investigation_organization_owner_required",
            "domain <> 'fraud_investigation' OR "
            "(organization_id IS NOT NULL AND organization_id <> '' "
            "AND owner_user_id IS NOT NULL AND owner_user_id <> '')",
        )

    with op.batch_alter_table("discrepancies") as batch:
        batch.alter_column(
            "source_type",
            existing_type=sa.String(length=16),
            nullable=False,
        )
        batch.create_foreign_key(
            "fk_discrepancy_source_transaction",
            "transactions",
            ["tenant_id", "source_transaction_id"],
            ["tenant_id", "id"],
            ondelete="RESTRICT",
        )
        batch.create_foreign_key(
            "fk_discrepancy_source_reconciliation_run",
            "tenant_workflow_records",
            ["tenant_id", "source_reconciliation_run_id"],
            ["tenant_id", "id"],
            ondelete="RESTRICT",
        )
        batch.create_check_constraint(
            "ck_discrepancy_source_association",
            "(source_type = 'transaction' AND source_transaction_id IS NOT NULL "
            "AND source_reconciliation_run_id IS NULL) OR "
            "(source_type = 'reconciliation' AND source_transaction_id IS NULL "
            "AND source_reconciliation_run_id IS NOT NULL) OR "
            "(source_type = 'operational' AND source_transaction_id IS NULL "
            "AND source_reconciliation_run_id IS NULL)",
        )

    if bind.dialect.name == "sqlite":
        op.execute(sa.text("""
            CREATE TRIGGER trg_discrepancy_transaction_reference_match_insert
            BEFORE INSERT ON discrepancies
            WHEN NEW.source_type = 'transaction'
              AND NOT EXISTS (
                SELECT 1 FROM transactions
                WHERE tenant_id = NEW.tenant_id
                  AND id = NEW.source_transaction_id
                  AND trans_id = NEW.trans_id
              )
            BEGIN
              SELECT RAISE(ABORT, 'discrepancy transaction source does not match trans_id');
            END
        """))
        op.execute(sa.text("""
            CREATE TRIGGER trg_discrepancy_transaction_reference_match_update
            BEFORE UPDATE OF trans_id, tenant_id, source_type, source_transaction_id ON discrepancies
            WHEN NEW.source_type = 'transaction'
              AND NOT EXISTS (
                SELECT 1 FROM transactions
                WHERE tenant_id = NEW.tenant_id
                  AND id = NEW.source_transaction_id
                  AND trans_id = NEW.trans_id
              )
            BEGIN
              SELECT RAISE(ABORT, 'discrepancy transaction source does not match trans_id');
            END
        """))
    elif bind.dialect.name == "postgresql":
        op.execute(sa.text("""
            CREATE OR REPLACE FUNCTION pesaguard_validate_discrepancy_transaction_source()
            RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF NEW.source_type = 'transaction' AND NOT EXISTS (
                    SELECT 1 FROM transactions
                    WHERE tenant_id = NEW.tenant_id
                      AND id = NEW.source_transaction_id
                      AND trans_id = NEW.trans_id
                ) THEN
                    RAISE EXCEPTION 'discrepancy transaction source does not match trans_id';
                END IF;
                RETURN NEW;
            END;
            $$
        """))
        for action in ("INSERT", "UPDATE"):
            op.execute(sa.text(f"""
                CREATE TRIGGER trg_discrepancy_transaction_reference_match_{action.lower()}
                BEFORE {action} ON discrepancies FOR EACH ROW
                EXECUTE FUNCTION pesaguard_validate_discrepancy_transaction_source()
            """))

    if bind.dialect.name == "sqlite":
        op.execute(sa.text("""
            CREATE TRIGGER trg_investigation_evidence_append_only
            BEFORE UPDATE OF payload ON tenant_workflow_records
            WHEN OLD.domain = 'fraud_investigation'
              AND (
                (
                  json_type(NEW.payload, '$.evidence') IS NOT NULL
                  AND json_type(NEW.payload, '$.evidence') <> 'array'
                )
                OR EXISTS (
                  SELECT 1
                  FROM json_each(COALESCE(json_extract(OLD.payload, '$.evidence'), '[]')) AS old_item
                  WHERE old_item.key >= COALESCE(
                    json_array_length(json_extract(NEW.payload, '$.evidence')), 0
                  )
                  OR CASE
                    WHEN old_item.type IN ('object', 'array')
                    THEN json(old_item.value) IS NOT json(json_extract(
                      NEW.payload, '$.evidence[' || old_item.key || ']'
                    ))
                    ELSE old_item.value IS NOT json_extract(
                      NEW.payload, '$.evidence[' || old_item.key || ']'
                    )
                  END
                )
              )
            BEGIN
              SELECT RAISE(ABORT, 'investigation evidence is append-only');
            END
        """))
    elif bind.dialect.name == "postgresql":
        op.execute(sa.text("""
            CREATE OR REPLACE FUNCTION pesaguard_investigation_evidence_append_only()
            RETURNS trigger LANGUAGE plpgsql AS $$
            DECLARE
                old_items jsonb;
                new_items jsonb;
            BEGIN
                old_items := COALESCE(OLD.payload::jsonb->'evidence', '[]'::jsonb);
                new_items := COALESCE(NEW.payload::jsonb->'evidence', '[]'::jsonb);
                IF jsonb_typeof(new_items) <> 'array'
                   OR jsonb_array_length(new_items) < jsonb_array_length(old_items)
                   OR EXISTS (
                       SELECT 1
                       FROM jsonb_array_elements(old_items) WITH ORDINALITY AS old_item(item, ordinal)
                       WHERE new_items->((old_item.ordinal - 1)::int) IS DISTINCT FROM old_item.item
                   )
                THEN
                    RAISE EXCEPTION 'investigation evidence is append-only';
                END IF;
                RETURN NEW;
            END;
            $$
        """))
        op.execute(sa.text("""
            CREATE TRIGGER trg_investigation_evidence_append_only
            BEFORE UPDATE OF payload ON tenant_workflow_records
            FOR EACH ROW WHEN (OLD.domain = 'fraud_investigation')
            EXECUTE FUNCTION pesaguard_investigation_evidence_append_only()
        """))
    else:
        raise RuntimeError(f"Unsupported migration database dialect: {bind.dialect.name}")


def downgrade():
    dialect = op.get_bind().dialect.name
    if dialect == "sqlite":
        op.execute(sa.text(
            "DROP TRIGGER trg_investigation_evidence_append_only"
        ))
    elif dialect == "postgresql":
        op.execute(sa.text(
            "DROP TRIGGER trg_investigation_evidence_append_only "
            "ON tenant_workflow_records"
        ))
        op.execute(sa.text(
            "DROP FUNCTION pesaguard_investigation_evidence_append_only()"
        ))
        op.execute(sa.text(
            "DROP TRIGGER trg_discrepancy_transaction_reference_match_insert "
            "ON discrepancies"
        ))
        op.execute(sa.text(
            "DROP TRIGGER trg_discrepancy_transaction_reference_match_update "
            "ON discrepancies"
        ))
        op.execute(sa.text(
            "DROP FUNCTION pesaguard_validate_discrepancy_transaction_source()"
        ))
    if dialect == "sqlite":
        op.execute(sa.text(
            "DROP TRIGGER trg_discrepancy_transaction_reference_match_insert"
        ))
        op.execute(sa.text(
            "DROP TRIGGER trg_discrepancy_transaction_reference_match_update"
        ))
    with op.batch_alter_table("tenant_workflow_records") as batch:
        batch.drop_constraint(
            "ck_investigation_organization_owner_required",
            type_="check",
        )
        batch.drop_constraint(
            "fk_workflow_investigation_owner_membership",
            type_="foreignkey",
        )
        batch.drop_column("owner_user_id")
    with op.batch_alter_table("discrepancies") as batch:
        batch.drop_constraint(
            "ck_discrepancy_source_association",
            type_="check",
        )
        batch.drop_constraint(
            "fk_discrepancy_source_reconciliation_run",
            type_="foreignkey",
        )
        batch.drop_constraint(
            "fk_discrepancy_source_transaction",
            type_="foreignkey",
        )
        batch.drop_column("source_reconciliation_run_id")
        batch.drop_column("source_transaction_id")
        batch.drop_column("source_type")
