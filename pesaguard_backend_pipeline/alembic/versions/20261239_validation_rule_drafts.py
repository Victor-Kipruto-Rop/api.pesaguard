"""Persist tenant validation-rule drafts."""

import sqlalchemy as sa
from alembic import op

revision = "20261239_validation_rule_drafts"
down_revision = "20261238_column_mapping_drafts"
branch_labels = None
depends_on = None

_OLD_DOMAIN_CHECK = (
    "domain IN ('reconciliation_run','matching_rule','data_quality_finding',"
    "'scheduled_reconciliation','settlement_review','refund_reversal_request',"
    "'report_definition','report_run','fraud_investigation','privacy_request',"
    "'support_case','manual_match_proposal','column_mapping')"
)
_NEW_DOMAIN_CHECK = (
    "domain IN ('reconciliation_run','matching_rule','data_quality_finding',"
    "'scheduled_reconciliation','settlement_review','refund_reversal_request',"
    "'report_definition','report_run','fraud_investigation','privacy_request',"
    "'support_case','manual_match_proposal','column_mapping','validation_rule')"
)


def upgrade():
    with op.batch_alter_table("tenant_workflow_records") as batch_op:
        batch_op.drop_constraint("ck_workflow_domain", type_="check")
        batch_op.create_check_constraint("ck_workflow_domain", _NEW_DOMAIN_CHECK)


def downgrade():
    if op.get_bind().execute(
        sa.text(
            "SELECT 1 FROM tenant_workflow_records "
            "WHERE domain = 'validation_rule' LIMIT 1"
        )
    ).first():
        raise RuntimeError(
            "Cannot remove validation-rule support while rule drafts exist."
        )
    with op.batch_alter_table("tenant_workflow_records") as batch_op:
        batch_op.drop_constraint("ck_workflow_domain", type_="check")
        batch_op.create_check_constraint("ck_workflow_domain", _OLD_DOMAIN_CHECK)
