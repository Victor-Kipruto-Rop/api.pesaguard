"""Persist public website submissions and deduplicate their notification intents."""

from alembic import op
import sqlalchemy as sa

revision = "20261119_public_submissions"
down_revision = ("20261113_textbee_two_way_sms", "20261106_status_resend_events")
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "public_submissions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("reference", sa.String(length=32), nullable=False),
        sa.Column("submission_type", sa.String(length=32), nullable=False),
        sa.Column("idempotency_key", sa.String(length=255), nullable=False),
        sa.Column("payload_hash", sa.String(length=64), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(length=24), server_default="received", nullable=False),
        sa.Column("user_agent", sa.String(length=255), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint(
            "submission_type IN ('contact', 'sales_enquiry', 'demo_request', 'support_ticket')",
            name="ck_public_submission_type",
        ),
        sa.CheckConstraint(
            "status IN ('received', 'reviewed', 'closed')",
            name="ck_public_submission_status",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("reference", name="uq_public_submission_reference"),
        sa.UniqueConstraint(
            "submission_type", "idempotency_key", name="uq_public_submission_idempotency"
        ),
    )
    op.create_index(
        "ix_public_submission_type_created",
        "public_submissions",
        ["submission_type", "created_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_public_submission_type_created", table_name="public_submissions")
    op.drop_table("public_submissions")
