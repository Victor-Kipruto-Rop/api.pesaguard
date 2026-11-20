"""Add contact management fields and conversation records."""

import sqlalchemy as sa
from alembic import op

revision = "20261120_contact_conversations"
down_revision = "20261119_contact_ref"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    timestamp_default = (
        sa.text("CURRENT_TIMESTAMP")
        if bind.dialect.name == "sqlite"
        else sa.func.now()
    )
    op.add_column(
        "public_contact_enquiries",
        sa.Column("status", sa.String(length=32), server_default="new", nullable=False),
    )
    op.add_column(
        "public_contact_enquiries",
        sa.Column("priority", sa.String(length=16), server_default="normal", nullable=False),
    )
    op.add_column(
        "public_contact_enquiries",
        sa.Column("assigned_to", sa.String(length=128), nullable=True),
    )
    op.add_column(
        "public_contact_enquiries",
        sa.Column("is_read", sa.Boolean(), server_default=sa.false(), nullable=False),
    )
    op.add_column(
        "public_contact_enquiries",
        sa.Column("first_response_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "public_contact_enquiries",
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "public_contact_enquiries",
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "public_contact_enquiries",
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=timestamp_default,
            nullable=False,
        ),
    )
    if bind.dialect.name == "sqlite":
        with op.batch_alter_table("public_contact_enquiries", recreate="always") as batch:
            batch.create_check_constraint(
                "ck_public_contact_status",
                "status IN ('new', 'in_progress', 'waiting_for_customer', 'resolved', 'closed')",
            )
            batch.create_check_constraint(
                "ck_public_contact_priority",
                "priority IN ('low', 'normal', 'high', 'urgent')",
            )
    else:
        op.create_check_constraint(
            "ck_public_contact_status",
            "public_contact_enquiries",
            "status IN ('new', 'in_progress', 'waiting_for_customer', 'resolved', 'closed')",
        )
        op.create_check_constraint(
            "ck_public_contact_priority",
            "public_contact_enquiries",
            "priority IN ('low', 'normal', 'high', 'urgent')",
        )
    op.create_index(
        "ix_public_contact_status_created",
        "public_contact_enquiries",
        ["status", "created_at"],
    )
    op.create_index(
        "ix_public_contact_assigned_status",
        "public_contact_enquiries",
        ["assigned_to", "status"],
    )

    op.create_table(
        "public_contact_messages",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("enquiry_id", sa.String(length=36), nullable=False),
        sa.Column("idempotency_key", sa.String(length=255), nullable=False),
        sa.Column("sender_type", sa.String(length=20), nullable=False),
        sa.Column("sender_id", sa.String(length=128), nullable=True),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("direction", sa.String(length=16), nullable=False),
        sa.Column("message_type", sa.String(length=32), server_default="reply", nullable=False),
        sa.Column(
            "email_delivery_status",
            sa.String(length=24),
            server_default="not_applicable",
            nullable=False,
        ),
        sa.Column("email_provider", sa.String(length=64), nullable=True),
        sa.Column("email_message_id", sa.String(length=255), nullable=True),
        sa.Column("in_reply_to", sa.String(length=255), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=timestamp_default,
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=timestamp_default,
            nullable=False,
        ),
        sa.CheckConstraint(
            "sender_type IN ('customer', 'administrator', 'system')",
            name="ck_public_contact_message_sender_type",
        ),
        sa.CheckConstraint(
            "direction IN ('inbound', 'outbound')",
            name="ck_public_contact_message_direction",
        ),
        sa.ForeignKeyConstraint(
            ["enquiry_id"],
            ["public_contact_enquiries.id"],
            name="fk_public_contact_message_enquiry",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "enquiry_id",
            "idempotency_key",
            name="uq_public_contact_message_idempotency",
        ),
    )
    op.create_index(
        "ix_public_contact_messages_enquiry_created",
        "public_contact_messages",
        ["enquiry_id", "created_at"],
    )

    op.create_table(
        "public_contact_internal_notes",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("enquiry_id", sa.String(length=36), nullable=False),
        sa.Column("administrator_id", sa.String(length=128), nullable=False),
        sa.Column("note", sa.Text(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=timestamp_default,
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["enquiry_id"],
            ["public_contact_enquiries.id"],
            name="fk_public_contact_note_enquiry",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_public_contact_notes_enquiry_created",
        "public_contact_internal_notes",
        ["enquiry_id", "created_at"],
    )

    op.create_table(
        "public_contact_email_events",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("enquiry_id", sa.String(length=36), nullable=False),
        sa.Column("message_id", sa.String(length=36), nullable=True),
        sa.Column("provider", sa.String(length=64), nullable=False),
        sa.Column("provider_event_id", sa.String(length=255), nullable=False),
        sa.Column("event_type", sa.String(length=32), nullable=False),
        sa.Column("event_timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("event_metadata", sa.JSON(), server_default="{}", nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=timestamp_default,
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["enquiry_id"],
            ["public_contact_enquiries.id"],
            name="fk_public_contact_email_event_enquiry",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["message_id"],
            ["public_contact_messages.id"],
            name="fk_public_contact_email_event_message",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "provider",
            "provider_event_id",
            name="uq_public_contact_email_event_provider_id",
        ),
    )
    op.create_index(
        "ix_public_contact_email_events_enquiry_time",
        "public_contact_email_events",
        ["enquiry_id", "event_timestamp"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_public_contact_email_events_enquiry_time",
        table_name="public_contact_email_events",
    )
    op.drop_table("public_contact_email_events")
    op.drop_index(
        "ix_public_contact_notes_enquiry_created",
        table_name="public_contact_internal_notes",
    )
    op.drop_table("public_contact_internal_notes")
    op.drop_index(
        "ix_public_contact_messages_enquiry_created",
        table_name="public_contact_messages",
    )
    op.drop_table("public_contact_messages")
    op.drop_index("ix_public_contact_assigned_status", table_name="public_contact_enquiries")
    op.drop_index("ix_public_contact_status_created", table_name="public_contact_enquiries")
    op.drop_constraint("ck_public_contact_priority", "public_contact_enquiries", type_="check")
    op.drop_constraint("ck_public_contact_status", "public_contact_enquiries", type_="check")
    op.drop_column("public_contact_enquiries", "updated_at")
    op.drop_column("public_contact_enquiries", "closed_at")
    op.drop_column("public_contact_enquiries", "resolved_at")
    op.drop_column("public_contact_enquiries", "first_response_at")
    op.drop_column("public_contact_enquiries", "is_read")
    op.drop_column("public_contact_enquiries", "assigned_to")
    op.drop_column("public_contact_enquiries", "priority")
    op.drop_column("public_contact_enquiries", "status")
