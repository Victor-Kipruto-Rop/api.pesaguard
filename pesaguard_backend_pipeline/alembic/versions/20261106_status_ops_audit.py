"""Add private operator audit history to status operations."""

from alembic import op
import sqlalchemy as sa

revision = "20261106_status_ops_audit"
down_revision = "20261106_status_heartbeats"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "public_status_incidents",
        sa.Column("audit_log", sa.JSON(), nullable=False, server_default=sa.text("'[]'")),
    )
    op.add_column(
        "public_status_maintenance",
        sa.Column("audit_log", sa.JSON(), nullable=False, server_default=sa.text("'[]'")),
    )


def downgrade() -> None:
    op.drop_column("public_status_maintenance", "audit_log")
    op.drop_column("public_status_incidents", "audit_log")
