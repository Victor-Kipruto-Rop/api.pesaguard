"""Persist authenticated service and worker heartbeats."""

from alembic import op
import sqlalchemy as sa

revision = "20261106_status_heartbeats"
down_revision = "20261106_status_incidents_maintenance"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "public_status_heartbeats",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("service_id", sa.String(length=96), nullable=False),
        sa.Column("service_name", sa.String(length=160), nullable=False),
        sa.Column("instance_id", sa.String(length=96), nullable=False, server_default="default"),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("latency_ms", sa.Integer(), nullable=True),
        sa.Column("environment", sa.String(length=32), nullable=True),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("service_id", "instance_id", name="uq_public_status_heartbeat_service_instance"),
    )
    op.create_index(
        "ix_public_status_heartbeat_seen",
        "public_status_heartbeats",
        ["last_seen_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_public_status_heartbeat_seen", table_name="public_status_heartbeats")
    op.drop_table("public_status_heartbeats")
