"""Allow review-only manual match proposals in tenant workflows."""

import sqlalchemy as sa
from alembic import op

revision = "20261236_manual_match_proposals"
down_revision = "20261235_access_request_duplicate_review"
branch_labels = None
depends_on = None

_OLD_DOMAIN_CHECK = (
    "domain IN ('reconciliation_run','matching_rule','data_quality_finding',"
    "'scheduled_reconciliation','settlement_review','refund_reversal_request',"
    "'report_definition','report_run','fraud_investigation','privacy_request','support_case')"
)
_NEW_DOMAIN_CHECK = (
    "domain IN ('reconciliation_run','matching_rule','data_quality_finding',"
    "'scheduled_reconciliation','settlement_review','refund_reversal_request',"
    "'report_definition','report_run','fraud_investigation','privacy_request',"
    "'support_case','manual_match_proposal')"
)


def upgrade():
    with op.batch_alter_table("tenant_workflow_records") as batch_op:
        batch_op.drop_constraint("ck_workflow_domain", type_="check")
        batch_op.create_check_constraint("ck_workflow_domain", _NEW_DOMAIN_CHECK)


def downgrade():
    if op.get_bind().execute(
        sa.text(
            "SELECT 1 FROM tenant_workflow_records "
            "WHERE domain = 'manual_match_proposal' LIMIT 1"
        )
    ).first():
        raise RuntimeError(
            "Cannot remove manual-match proposal support while proposal records exist."
        )
    with op.batch_alter_table("tenant_workflow_records") as batch_op:
        batch_op.drop_constraint("ck_workflow_domain", type_="check")
        batch_op.create_check_constraint("ck_workflow_domain", _OLD_DOMAIN_CHECK)
