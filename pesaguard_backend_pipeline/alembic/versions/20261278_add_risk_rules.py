"""Add tenant risk-rule workflow domain support."""

from alembic import op
import sqlalchemy as sa


revision = "20261278_add_risk_rules"
down_revision = "20261277_account_identity_lifecycle_states"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("tenant_workflow_records") as batch:
        batch.drop_constraint("ck_workflow_domain", type_="check")
        batch.create_check_constraint(
            "ck_workflow_domain",
            "domain IN ('reconciliation_run','matching_rule','risk_rule','data_quality_finding','scheduled_reconciliation','settlement_review','refund_reversal_request','report_definition','report_run','fraud_investigation','privacy_request','support_case','manual_match_proposal','column_mapping','validation_rule')",
        )
        batch.drop_constraint("ck_workflow_status", type_="check")
        batch.create_check_constraint(
            "ck_workflow_status",
            "status IN ('draft','requested','queued','running','completed','failed','open','triage','in_progress','pending_review','approved','rejected','resolved','closed','disabled','archived','scheduled','cancelled','needs_information','expired')",
        )


def downgrade() -> None:
    incompatible = op.get_bind().execute(sa.text(
        "SELECT 1 FROM tenant_workflow_records WHERE domain = 'risk_rule' OR status = 'archived' LIMIT 1"
    )).scalar()
    if incompatible:
        raise RuntimeError(
            "Downgrade would discard risk rules or archived workflow state. "
            "Keep this schema and roll forward, or restore a verified pre-upgrade backup."
        )
    with op.batch_alter_table("tenant_workflow_records") as batch:
        batch.drop_constraint("ck_workflow_domain", type_="check")
        batch.create_check_constraint(
            "ck_workflow_domain",
            "domain IN ('reconciliation_run','matching_rule','data_quality_finding','scheduled_reconciliation','settlement_review','refund_reversal_request','report_definition','report_run','fraud_investigation','privacy_request','support_case','manual_match_proposal','column_mapping','validation_rule')",
        )
        batch.drop_constraint("ck_workflow_status", type_="check")
        batch.create_check_constraint(
            "ck_workflow_status",
            "status IN ('draft','requested','queued','running','completed','failed','open','triage','in_progress','pending_review','approved','rejected','resolved','closed','disabled','scheduled','cancelled','needs_information','expired')",
        )
