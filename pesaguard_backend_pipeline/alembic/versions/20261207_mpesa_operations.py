"""Persist B2C, B2B, and reversal request/callback correlations."""

from alembic import op
import sqlalchemy as sa


revision = "20261207_mpesa_operations"
down_revision = "20261206_mpesa_organization_stk_correlation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "mpesa_operation_correlations",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("organization_id", sa.String(length=128), nullable=False),
        sa.Column("integration_id", sa.String(length=64), nullable=False),
        sa.Column("service_code", sa.String(length=24), nullable=False),
        sa.Column("environment", sa.String(length=16), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("callback_token_digest", sa.String(length=64), nullable=False),
        sa.Column("callback_payload_digest", sa.String(length=64), nullable=True),
        sa.Column("amount", sa.Numeric(precision=18, scale=2), nullable=False),
        sa.Column("party_digest", sa.String(length=64), nullable=True),
        sa.Column("party_masked", sa.String(length=32), nullable=True),
        sa.Column("original_transaction_id", sa.String(length=128), nullable=True),
        sa.Column("originator_conversation_id", sa.String(length=128), nullable=True),
        sa.Column("conversation_id", sa.String(length=128), nullable=True),
        sa.Column("result_code", sa.Integer(), nullable=True),
        sa.Column("provider_transaction_id", sa.String(length=64), nullable=True),
        sa.Column("transaction_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ingestion_idempotency_key", sa.String(length=128), nullable=True),
        sa.Column("state", sa.String(length=24), nullable=False, server_default="DISPATCHING"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("callback_received_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["integration_id", "organization_id", "tenant_id"],
            [
                "mpesa_integrations.id",
                "mpesa_integrations.organization_id",
                "mpesa_integrations.tenant_id",
            ],
            name="fk_mpesa_operation_integration_scope",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "organization_id", "integration_id", "service_code", "idempotency_key",
            name="uq_mpesa_operation_org_integration_idempotency",
        ),
        sa.UniqueConstraint(
            "organization_id", "environment", "service_code", "originator_conversation_id",
            name="uq_mpesa_operation_org_env_originator",
        ),
        sa.UniqueConstraint(
            "organization_id", "environment", "service_code", "conversation_id",
            name="uq_mpesa_operation_org_env_conversation",
        ),
        sa.CheckConstraint(
            "service_code IN ('B2C', 'B2B', 'REVERSAL')",
            name="ck_mpesa_operation_service",
        ),
        sa.CheckConstraint(
            "environment IN ('sandbox', 'production')",
            name="ck_mpesa_operation_environment",
        ),
        sa.CheckConstraint(
            "state IN ('DISPATCHING', 'PENDING', 'SUCCEEDED', 'FAILED', 'TIMED_OUT', 'REVIEW_REQUIRED', 'DISPATCH_FAILED')",
            name="ck_mpesa_operation_state",
        ),
        sa.CheckConstraint("amount > 0", name="ck_mpesa_operation_amount_positive"),
        sa.CheckConstraint(
            "result_code IS NULL OR result_code >= 0",
            name="ck_mpesa_operation_result_code_nonnegative",
        ),
        sa.CheckConstraint(
            "length(trim(idempotency_key)) > 0",
            name="ck_mpesa_operation_idempotency_nonempty",
        ),
    )
    op.create_index(
        "ix_mpesa_operation_callback_lookup",
        "mpesa_operation_correlations",
        ["environment", "service_code", "originator_conversation_id", "conversation_id"],
    )
    op.create_index(
        "ix_mpesa_operation_reversal_scope",
        "mpesa_operation_correlations",
        ["organization_id", "integration_id", "service_code", "original_transaction_id", "state"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_mpesa_operation_reversal_scope",
        table_name="mpesa_operation_correlations",
    )
    op.drop_index(
        "ix_mpesa_operation_callback_lookup",
        table_name="mpesa_operation_correlations",
    )
    op.drop_table("mpesa_operation_correlations")
