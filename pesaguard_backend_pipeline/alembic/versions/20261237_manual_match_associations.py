"""Persist independently approved tenant manual-match associations."""

import sqlalchemy as sa
from alembic import op

revision = "20261237_manual_match_associations"
down_revision = "20261236_manual_match_proposals"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("expected_ledger_entries") as batch_op:
        batch_op.create_unique_constraint(
            "uq_expected_ledger_tenant_id",
            ["tenant_id", "id"],
        )
    with op.batch_alter_table("tenant_workflow_records") as batch_op:
        batch_op.create_unique_constraint(
            "uq_workflow_tenant_id",
            ["tenant_id", "id"],
        )

    op.create_table(
        "manual_match_associations",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("proposal_id", sa.String(length=64), nullable=False),
        sa.Column("transaction_id", sa.String(length=64), nullable=False),
        sa.Column("expected_ledger_entry_id", sa.String(length=64), nullable=False),
        sa.Column("transaction_reference", sa.String(length=255), nullable=False),
        sa.Column("expected_reference", sa.String(length=255), nullable=False),
        sa.Column("amount", sa.String(length=64), nullable=False),
        sa.Column("currency", sa.String(length=3), nullable=False),
        sa.Column("created_by", sa.String(length=128), nullable=False),
        sa.Column("reviewed_by", sa.String(length=128), nullable=False),
        sa.Column("review_reason", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "tenant_id IS NOT NULL AND tenant_id <> ''",
            name="ck_manual_match_association_tenant_nonempty",
        ),
        sa.CheckConstraint(
            "length(currency) = 3 AND currency = upper(currency)",
            name="ck_manual_match_association_currency",
        ),
        sa.CheckConstraint(
            "created_by <> reviewed_by",
            name="ck_manual_match_association_separation_of_duties",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "proposal_id"],
            ["tenant_workflow_records.tenant_id", "tenant_workflow_records.id"],
            ondelete="RESTRICT",
            name="fk_manual_match_association_proposal_tenant",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "transaction_id"],
            ["transactions.tenant_id", "transactions.id"],
            ondelete="RESTRICT",
            name="fk_manual_match_association_transaction_tenant",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "expected_ledger_entry_id"],
            ["expected_ledger_entries.tenant_id", "expected_ledger_entries.id"],
            ondelete="RESTRICT",
            name="fk_manual_match_association_ledger_tenant",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "tenant_id",
            "transaction_id",
            name="uq_manual_match_association_tenant_transaction",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "expected_ledger_entry_id",
            name="uq_manual_match_association_tenant_ledger",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "proposal_id",
            name="uq_manual_match_association_tenant_proposal",
        ),
    )
    op.create_index(
        "ix_manual_match_association_tenant_created",
        "manual_match_associations",
        ["tenant_id", "created_at"],
    )


def downgrade():
    if op.get_bind().execute(
        sa.text("SELECT 1 FROM manual_match_associations LIMIT 1")
    ).first():
        raise RuntimeError(
            "Cannot remove manual-match association support while associations exist."
        )
    op.drop_index(
        "ix_manual_match_association_tenant_created",
        table_name="manual_match_associations",
    )
    op.drop_table("manual_match_associations")
    with op.batch_alter_table("tenant_workflow_records") as batch_op:
        batch_op.drop_constraint("uq_workflow_tenant_id", type_="unique")
    with op.batch_alter_table("expected_ledger_entries") as batch_op:
        batch_op.drop_constraint("uq_expected_ledger_tenant_id", type_="unique")
