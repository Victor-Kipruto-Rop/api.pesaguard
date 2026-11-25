"""Persist read receipts for public request notifications."""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = "20261232_public_request_notification_reads"
down_revision = "20261231_assisted_request_decisions"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "public_request_notification_reads",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("enquiry_id", sa.String(length=36), nullable=False),
        sa.Column("event_key", sa.String(length=128), nullable=False),
        sa.Column(
            "read_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.ForeignKeyConstraint(
            ["enquiry_id"],
            ["public_contact_enquiries.id"],
            ondelete="CASCADE",
            name="fk_public_request_notification_read_enquiry",
        ),
        sa.UniqueConstraint(
            "enquiry_id",
            "event_key",
            name="uq_public_request_notification_read_event",
        ),
    )
    op.create_index(
        "ix_public_request_notification_read_request",
        "public_request_notification_reads",
        ["enquiry_id", "read_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_public_request_notification_read_request",
        table_name="public_request_notification_reads",
    )
    op.drop_table("public_request_notification_reads")
