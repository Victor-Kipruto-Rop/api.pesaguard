"""Persist the authenticated uploader on each import job."""

import sqlalchemy as sa
from alembic import op


revision = "20261246_import_job_uploader_identity"
down_revision = "20261245_add_oidc_login_states"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "import_jobs",
        sa.Column("uploader_user_id", sa.String(), nullable=True),
    )


def downgrade():
    if op.get_bind().execute(
        sa.text(
            "SELECT 1 FROM import_jobs "
            "WHERE uploader_user_id IS NOT NULL LIMIT 1"
        )
    ).first():
        raise RuntimeError(
            "Cannot remove uploader identities while stored import ownership exists."
        )
    op.drop_column("import_jobs", "uploader_user_id")
