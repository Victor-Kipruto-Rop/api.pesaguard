"""Link tenant reconciliation runs to immutable source transaction records."""

from alembic import op
import sqlalchemy as sa


revision = "20261255_reconciliation_batch_runs"
down_revision = "20261254_transaction_review_states"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "reconciliation_batch_run_items",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("run_id", sa.String(length=64), nullable=False),
        sa.Column("transaction_id", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=16), server_default="queued", nullable=False),
        sa.Column("error_code", sa.String(length=64), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('queued','running','completed','failed','skipped')",
            name="ck_reconciliation_run_item_status",
        ),
        sa.CheckConstraint(
            "tenant_id IS NOT NULL AND tenant_id <> ''",
            name="ck_reconciliation_run_item_tenant_nonempty",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "run_id"],
            ["tenant_workflow_records.tenant_id", "tenant_workflow_records.id"],
            name="fk_reconciliation_run_item_workflow_tenant",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "transaction_id"],
            ["transactions.tenant_id", "transactions.id"],
            name="fk_reconciliation_run_item_transaction_tenant",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "tenant_id", "transaction_id",
            name="uq_reconciliation_run_item_transaction",
        ),
        sa.UniqueConstraint(
            "tenant_id", "run_id", "transaction_id",
            name="uq_reconciliation_run_item_membership",
        ),
    )
    op.create_index(
        "ix_reconciliation_run_item_tenant_run_status",
        "reconciliation_batch_run_items",
        ["tenant_id", "run_id", "status"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_reconciliation_run_item_tenant_run_status",
        table_name="reconciliation_batch_run_items",
    )
    op.drop_table("reconciliation_batch_run_items")
