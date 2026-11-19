"""Persist public incident and maintenance lifecycle records."""

from alembic import op
import sqlalchemy as sa

revision = "20261106_status_incidents_maintenance"
down_revision = "20261106_public_status_history"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "public_status_incidents",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("title", sa.String(length=180), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False, server_default="major"),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="investigating"),
        sa.Column("services", sa.JSON(), nullable=False),
        sa.Column("timeline", sa.JSON(), nullable=False),
        sa.Column("source", sa.String(length=32), nullable=False, server_default="operator"),
        sa.Column("fingerprint", sa.String(length=64), nullable=True),
        sa.Column("is_public", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index(
        "ix_public_status_incidents_public_status",
        "public_status_incidents",
        ["is_public", "status", "created_at"],
    )
    op.create_index(
        "ix_public_status_incidents_source_status",
        "public_status_incidents",
        ["source", "status"],
    )

    op.create_table(
        "public_status_maintenance",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("title", sa.String(length=180), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="scheduled"),
        sa.Column("services", sa.JSON(), nullable=False),
        sa.Column("timeline", sa.JSON(), nullable=False),
        sa.Column("scheduled_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("scheduled_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expected_duration", sa.String(length=64), nullable=True),
        sa.Column("is_public", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index(
        "ix_public_status_maintenance_public_status_start",
        "public_status_maintenance",
        ["is_public", "status", "scheduled_start"],
    )


def downgrade() -> None:
    op.drop_index("ix_public_status_maintenance_public_status_start", table_name="public_status_maintenance")
    op.drop_table("public_status_maintenance")
    op.drop_index("ix_public_status_incidents_source_status", table_name="public_status_incidents")
    op.drop_index("ix_public_status_incidents_public_status", table_name="public_status_incidents")
    op.drop_table("public_status_incidents")
