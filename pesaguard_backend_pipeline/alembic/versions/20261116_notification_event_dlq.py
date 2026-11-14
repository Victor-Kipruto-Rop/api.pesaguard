"""Persist malformed notification Kafka events for operator recovery."""
from alembic import op
import sqlalchemy as sa

revision = "20261116_notification_event_dlq"
down_revision = "20261115_notification_engine"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "notification_event_dead_letters",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("tenant_id", sa.String(128), nullable=True),
        sa.Column("source_topic", sa.String(249), nullable=False),
        sa.Column("source_partition", sa.Integer(), nullable=False),
        sa.Column("source_offset", sa.Integer(), nullable=False),
        sa.Column("event_id", sa.String(128), nullable=True),
        sa.Column("error_code", sa.String(64), nullable=False),
        sa.Column("error_detail", sa.Text(), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False, server_default=sa.text("'{}'")),
        sa.Column("status", sa.String(16), nullable=False, server_default=sa.text("'open'")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("resolved_at", sa.DateTime(timezone=True)),
        sa.UniqueConstraint(
            "source_topic", "source_partition", "source_offset",
            name="uq_notification_event_dead_letter_source",
        ),
        sa.CheckConstraint(
            "status IN ('open','replayed','discarded')",
            name="ck_notification_event_dead_letter_status",
        ),
    )
    op.create_index(
        "ix_notification_event_dead_letters_status",
        "notification_event_dead_letters",
        ["status", "created_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_notification_event_dead_letters_status",
        table_name="notification_event_dead_letters",
    )
    op.drop_table("notification_event_dead_letters")
