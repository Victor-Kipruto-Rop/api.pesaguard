"""Persist bounded import pipeline stage history."""

import sqlalchemy as sa
from alembic import op

revision = "20261240_import_pipeline_stages"
down_revision = "20261239_validation_rule_drafts"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "import_jobs",
        sa.Column("current_stage", sa.String(length=32), nullable=True),
    )
    op.add_column(
        "import_jobs",
        sa.Column(
            "pipeline_stage_history",
            sa.JSON(),
            nullable=False,
            server_default="[]",
        ),
    )


def downgrade():
    if op.get_bind().execute(
        sa.text(
            "SELECT 1 FROM import_jobs WHERE current_stage IS NOT NULL LIMIT 1"
        )
    ).first():
        raise RuntimeError(
            "Cannot remove import pipeline stages while stage history exists."
        )
    op.drop_column("import_jobs", "pipeline_stage_history")
    op.drop_column("import_jobs", "current_stage")
