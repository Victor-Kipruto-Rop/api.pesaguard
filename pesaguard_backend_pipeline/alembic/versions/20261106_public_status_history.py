"""Persist verified public status monitoring samples."""

from alembic import op
import sqlalchemy as sa

revision = "20261106_public_status_history"
down_revision = "20261104_add_fcm_push_outbox"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "public_status_snapshots",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("overall_status", sa.String(length=24), nullable=False),
        sa.Column("services", sa.JSON(), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index(
        "ix_public_status_snapshots_checked_at",
        "public_status_snapshots",
        ["checked_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_public_status_snapshots_checked_at", table_name="public_status_snapshots")
    op.drop_table("public_status_snapshots")
