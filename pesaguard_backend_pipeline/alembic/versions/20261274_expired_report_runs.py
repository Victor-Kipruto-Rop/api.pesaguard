"""Support expired generated report artifacts."""

import sqlalchemy as sa
from alembic import op

revision = "20261274_expired_report_runs"
down_revision = "20261273_investigation_exception_integrity"
branch_labels = None
depends_on = None

_OLD_STATUS_CHECK = (
    "status IN ('draft','requested','queued','running','completed','failed',"
    "'open','triage','in_progress','pending_review','approved','rejected',"
    "'resolved','closed','disabled','scheduled','cancelled','needs_information')"
)
_NEW_STATUS_CHECK = (
    "status IN ('draft','requested','queued','running','completed','failed',"
    "'open','triage','in_progress','pending_review','approved','rejected',"
    "'resolved','closed','disabled','scheduled','cancelled','needs_information',"
    "'expired')"
)


def upgrade():
    with op.batch_alter_table("tenant_workflow_records") as batch_op:
        batch_op.drop_constraint("ck_workflow_status", type_="check")
        batch_op.create_check_constraint("ck_workflow_status", _NEW_STATUS_CHECK)


def downgrade():
    if op.get_bind().execute(
        sa.text(
            "SELECT 1 FROM tenant_workflow_records "
            "WHERE domain = 'report_run' AND status = 'expired' LIMIT 1"
        )
    ).first():
        raise RuntimeError(
            "Cannot remove expired report-run support while expired reports exist."
        )
    with op.batch_alter_table("tenant_workflow_records") as batch_op:
        batch_op.drop_constraint("ck_workflow_status", type_="check")
        batch_op.create_check_constraint("ck_workflow_status", _OLD_STATUS_CHECK)
