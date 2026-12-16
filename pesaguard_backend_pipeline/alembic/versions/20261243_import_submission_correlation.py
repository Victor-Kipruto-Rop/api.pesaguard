"""Persist the API submission correlation ID on import jobs."""

import sqlalchemy as sa
from alembic import op

revision = "20261243_import_submission_correlation"
down_revision = "20261242_import_validation_rule_snapshots"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "import_jobs",
        sa.Column("submission_correlation_id", sa.String(length=128), nullable=True),
    )


def downgrade():
    if op.get_bind().execute(
        sa.text(
            "SELECT 1 FROM import_jobs "
            "WHERE submission_correlation_id IS NOT NULL LIMIT 1"
        )
    ).first():
        raise RuntimeError(
            "Cannot remove import submission correlation IDs while stored IDs exist."
        )
    op.drop_column("import_jobs", "submission_correlation_id")
