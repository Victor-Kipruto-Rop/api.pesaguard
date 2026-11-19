"""Persist public contact enquiries and delivery state."""

from alembic import op
import sqlalchemy as sa

revision = "20261118_add_public_contact_enquiries"
down_revision = "20261104_add_fcm_push_outbox"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "public_contact_enquiries",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("idempotency_key", sa.String(length=36), nullable=False),
        sa.Column("payload_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("full_name", sa.String(length=150), nullable=False),
        sa.Column("work_email", sa.String(length=254), nullable=False),
        sa.Column("organization", sa.String(length=200), nullable=True),
        sa.Column("subject", sa.String(length=160), nullable=False),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column(
            "notification_sent",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
        sa.Column(
            "acknowledgement_sent",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "length(full_name) > 0",
            name="ck_public_contact_full_name_nonempty",
        ),
        sa.CheckConstraint(
            "length(work_email) > 0",
            name="ck_public_contact_email_nonempty",
        ),
        sa.CheckConstraint(
            "length(message) >= 10",
            name="ck_public_contact_message_min_length",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("idempotency_key", name="uq_public_contact_idempotency"),
    )
    op.create_index(
        "ix_public_contact_created_at",
        "public_contact_enquiries",
        ["created_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_public_contact_created_at", table_name="public_contact_enquiries")
    op.drop_table("public_contact_enquiries")
