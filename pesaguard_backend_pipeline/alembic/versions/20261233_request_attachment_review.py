"""Track customer-visible request document review state."""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = "20261233_request_attachment_review"
down_revision = "20261232_public_request_notification_reads"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "request_document_requirements",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("request_id", sa.String(length=36), nullable=False),
        sa.Column("idempotency_key", sa.String(length=255), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=True),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("description", sa.String(length=1000), nullable=False),
        sa.Column("required", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="requested"),
        sa.Column("requested_by", sa.String(length=128), nullable=False),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(
            ["request_id"],
            ["public_contact_enquiries.id"],
            ondelete="CASCADE",
            name="fk_request_document_requirement_request",
        ),
        sa.CheckConstraint(
            "status IN ('requested', 'submitted', 'accepted', 'rejected', "
            "'replacement_required', 'fulfilled', 'cancelled')",
            name="ck_request_document_requirement_status",
        ),
        sa.UniqueConstraint(
            "request_id",
            "idempotency_key",
            name="uq_request_document_requirement_idempotency",
        ),
    )
    op.create_index(
        "ix_request_document_requirement_request",
        "request_document_requirements",
        ["request_id", "status", "created_at"],
    )
    with op.batch_alter_table("request_attachments") as batch:
        batch.add_column(sa.Column("requirement_id", sa.String(length=64), nullable=True))
        batch.add_column(
            sa.Column(
                "review_status",
                sa.String(length=32),
                nullable=False,
                server_default="pending_review",
            )
        )
        batch.add_column(sa.Column("review_message", sa.String(length=1000), nullable=True))
        batch.add_column(sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("replaces_attachment_id", sa.String(length=64), nullable=True))
        batch.create_foreign_key(
            "fk_request_attachment_requirement",
            "request_document_requirements",
            ["requirement_id"],
            ["id"],
            ondelete="SET NULL",
        )
        batch.create_foreign_key(
            "fk_request_attachment_replacement",
            "request_attachments",
            ["replaces_attachment_id"],
            ["id"],
            ondelete="SET NULL",
        )
        batch.create_check_constraint(
            "ck_request_attachment_review_status",
            "review_status IN ('pending_review', 'accepted', 'rejected', 'replacement_required')",
        )


def downgrade() -> None:
    with op.batch_alter_table("request_attachments") as batch:
        batch.drop_constraint("ck_request_attachment_review_status", type_="check")
        batch.drop_constraint("fk_request_attachment_replacement", type_="foreignkey")
        batch.drop_constraint("fk_request_attachment_requirement", type_="foreignkey")
        batch.drop_column("replaces_attachment_id")
        batch.drop_column("reviewed_at")
        batch.drop_column("review_message")
        batch.drop_column("review_status")
        batch.drop_column("requirement_id")
    op.drop_index(
        "ix_request_document_requirement_request",
        table_name="request_document_requirements",
    )
    op.drop_table("request_document_requirements")
