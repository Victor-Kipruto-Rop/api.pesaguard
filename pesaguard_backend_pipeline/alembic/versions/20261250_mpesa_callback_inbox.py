"""Persist authenticated C2B confirmations before asynchronous processing."""

from alembic import op
import sqlalchemy as sa


revision = "20261250_mpesa_callback_inbox"
down_revision = "20261249_provisioning_cycles"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "mpesa_callback_inbox_events",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("organization_id", sa.String(length=128), nullable=True),
        sa.Column("integration_id", sa.String(length=128), nullable=True),
        sa.Column("environment", sa.String(length=16), nullable=False),
        sa.Column("provider_account_scope", sa.String(length=255), nullable=False),
        sa.Column("provider_transaction_id", sa.String(length=255), nullable=False),
        sa.Column("payload_hash", sa.String(length=64), nullable=False),
        sa.Column("payload_ciphertext", sa.Text(), nullable=False),
        sa.Column(
            "status",
            sa.String(length=24),
            server_default="pending",
            nullable=False,
        ),
        sa.Column("attempt_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("max_attempts", sa.Integer(), server_default="5", nullable=False),
        sa.Column(
            "available_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column("lease_owner", sa.String(length=128), nullable=True),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error_code", sa.String(length=64), nullable=True),
        sa.Column(
            "received_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column("processed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "tenant_id IS NOT NULL AND tenant_id <> ''",
            name="ck_mpesa_callback_inbox_tenant_id_nonempty",
        ),
        sa.CheckConstraint(
            "environment IN ('sandbox', 'production', 'legacy')",
            name="ck_mpesa_callback_inbox_environment",
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'processing', 'retrying', 'processed', 'quarantined', 'dead_letter')",
            name="ck_mpesa_callback_inbox_status",
        ),
        sa.CheckConstraint(
            "attempt_count >= 0 AND max_attempts > 0",
            name="ck_mpesa_callback_inbox_attempt_counts",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "tenant_id",
            "provider_account_scope",
            "provider_transaction_id",
            "payload_hash",
            name="uq_mpesa_callback_inbox_event_identity",
        ),
    )
    op.create_index(
        "ix_mpesa_callback_inbox_due",
        "mpesa_callback_inbox_events",
        ["status", "available_at", "received_at"],
    )
    op.create_index(
        "ix_mpesa_callback_inbox_lease",
        "mpesa_callback_inbox_events",
        ["status", "lease_expires_at"],
    )
    op.create_index(
        "ix_mpesa_callback_inbox_tenant_status",
        "mpesa_callback_inbox_events",
        ["tenant_id", "status", "received_at"],
    )


def downgrade() -> None:
    connection = op.get_bind()
    has_events = connection.execute(
        sa.text("SELECT 1 FROM mpesa_callback_inbox_events LIMIT 1")
    ).first()
    if has_events is not None:
        raise RuntimeError(
            "M-Pesa callback inbox evidence exists; downgrade would delete it."
        )
    op.drop_index(
        "ix_mpesa_callback_inbox_tenant_status",
        table_name="mpesa_callback_inbox_events",
    )
    op.drop_index(
        "ix_mpesa_callback_inbox_due",
        table_name="mpesa_callback_inbox_events",
    )
    op.drop_index(
        "ix_mpesa_callback_inbox_lease",
        table_name="mpesa_callback_inbox_events",
    )
    op.drop_table("mpesa_callback_inbox_events")
