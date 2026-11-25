"""Add short-lived guest sessions for public request tracking."""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = "20261228_public_request_tracking_sessions"
down_revision = "20261227_add_missing_runtime_tables"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "public_request_tracking_sessions",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "enquiry_id",
            sa.String(36),
            sa.ForeignKey("public_contact_enquiries.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("token_hash", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_used_at", sa.DateTime(timezone=True)),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
        sa.UniqueConstraint("token_hash", name="uq_public_request_tracking_session_token_hash"),
    )
    op.create_index(
        "ix_public_request_tracking_session_enquiry_expiry",
        "public_request_tracking_sessions",
        ["enquiry_id", "expires_at"],
    )
    op.create_index(
        "ix_public_request_tracking_session_expiry",
        "public_request_tracking_sessions",
        ["expires_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_public_request_tracking_session_expiry",
        table_name="public_request_tracking_sessions",
    )
    op.drop_index(
        "ix_public_request_tracking_session_enquiry_expiry",
        table_name="public_request_tracking_sessions",
    )
    op.drop_table("public_request_tracking_sessions")
