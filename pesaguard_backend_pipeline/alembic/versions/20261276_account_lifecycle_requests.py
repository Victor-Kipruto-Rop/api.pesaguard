"""Persist authenticated account deactivation and deletion requests."""

import sqlalchemy as sa
from alembic import op


revision = "20261276_account_lifecycle_requests"
down_revision = "20261275_import_worker_leases"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "account_lifecycle_requests",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("user_id", sa.String(length=255), nullable=False),
        sa.Column("request_type", sa.String(length=24), nullable=False),
        sa.Column(
            "status",
            sa.String(length=24),
            nullable=False,
            server_default="pending_review",
        ),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("reviewed_by", sa.String(length=255), nullable=True),
        sa.Column("review_reason", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "request_type IN ('deactivation', 'deletion')",
            name="ck_account_lifecycle_request_type",
        ),
        sa.CheckConstraint(
            "status IN ('pending_review', 'approved', 'rejected', 'cancelled', 'completed')",
            name="ck_account_lifecycle_request_status",
        ),
        sa.CheckConstraint(
            "tenant_id IS NOT NULL AND tenant_id <> ''",
            name="ck_account_lifecycle_request_tenant_nonempty",
        ),
    )
    op.create_index(
        "ix_account_lifecycle_user_created",
        "account_lifecycle_requests",
        ["tenant_id", "user_id", "created_at"],
    )
    op.create_index(
        "uq_account_lifecycle_pending_request",
        "account_lifecycle_requests",
        ["tenant_id", "user_id"],
        unique=True,
        postgresql_where=sa.text("status = 'pending_review'"),
        sqlite_where=sa.text("status = 'pending_review'"),
    )


def downgrade() -> None:
    op.drop_index(
        "uq_account_lifecycle_pending_request",
        table_name="account_lifecycle_requests",
    )
    op.drop_index(
        "ix_account_lifecycle_user_created",
        table_name="account_lifecycle_requests",
    )
    op.drop_table("account_lifecycle_requests")
