"""Persist a tenant mapping snapshot on each mapped import job."""

import sqlalchemy as sa
from alembic import op

revision = "20261241_import_column_mapping_snapshot"
down_revision = "20261240_import_pipeline_stages"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "import_jobs",
        sa.Column("column_mapping_id", sa.String(length=200), nullable=True),
    )
    op.add_column(
        "import_jobs",
        sa.Column("column_mapping_version", sa.Integer(), nullable=True),
    )
    op.add_column(
        "import_jobs",
        sa.Column("column_mapping_snapshot", sa.JSON(), nullable=True),
    )


def downgrade():
    if op.get_bind().execute(
        sa.text(
            "SELECT 1 FROM import_jobs WHERE column_mapping_id IS NOT NULL "
            "OR column_mapping_snapshot IS NOT NULL LIMIT 1"
        )
    ).first():
        raise RuntimeError(
            "Cannot remove column mapping snapshots while mapped import jobs exist."
        )
    op.drop_column("import_jobs", "column_mapping_snapshot")
    op.drop_column("import_jobs", "column_mapping_version")
    op.drop_column("import_jobs", "column_mapping_id")
