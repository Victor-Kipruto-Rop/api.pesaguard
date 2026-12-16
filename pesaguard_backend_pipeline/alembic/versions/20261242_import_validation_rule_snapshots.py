"""Persist explicitly selected validation rules on each import job."""

import sqlalchemy as sa
from alembic import op

revision = "20261242_import_validation_rule_snapshots"
down_revision = "20261241_import_column_mapping_snapshot"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "import_jobs",
        sa.Column("validation_rule_snapshots", sa.JSON(), nullable=True),
    )


def downgrade():
    if op.get_bind().execute(
        sa.text(
            "SELECT 1 FROM import_jobs "
            "WHERE validation_rule_snapshots IS NOT NULL LIMIT 1"
        )
    ).first():
        raise RuntimeError(
            "Cannot remove validation-rule snapshots while selected-rule import jobs exist."
        )
    op.drop_column("import_jobs", "validation_rule_snapshots")
