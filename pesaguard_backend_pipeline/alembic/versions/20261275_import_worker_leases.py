"""Track import worker leases for stale-job recovery."""

import sqlalchemy as sa
from alembic import op

revision = "20261275_import_worker_leases"
down_revision = "20261274_expired_report_runs"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "import_jobs",
        sa.Column("last_heartbeat_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "import_jobs",
        sa.Column("worker_id", sa.String(length=128), nullable=True),
    )
    op.create_index(
        "ix_import_jobs_status_heartbeat",
        "import_jobs",
        ["status", "last_heartbeat_at"],
        unique=False,
    )


def downgrade():
    op.drop_index("ix_import_jobs_status_heartbeat", table_name="import_jobs")
    op.drop_column("import_jobs", "worker_id")
    op.drop_column("import_jobs", "last_heartbeat_at")
