"""Persist tenant transaction review decisions separately from lifecycle."""

from alembic import op
import sqlalchemy as sa


revision = "20261254_transaction_review_states"
down_revision = "20261253_harden_google_auth_identity"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "transaction_review_states",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("tenant_id", sa.String(), nullable=False),
        sa.Column("transaction_id", sa.String(), nullable=False),
        sa.Column("review_state", sa.String(length=16), server_default="open", nullable=False),
        sa.Column("reviewed_by_user_id", sa.String(length=128), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_by_user_id", sa.String(length=128), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False),
        sa.Column("version", sa.Integer(), server_default="1", nullable=False),
        sa.CheckConstraint(
            "review_state IN ('open', 'reviewed', 'disputed', 'matched', 'unmatched')",
            name="ck_transaction_review_state",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "transaction_id"],
            ["transactions.tenant_id", "transactions.id"],
            name="fk_transaction_review_scope_transaction",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "transaction_id", name="uq_transaction_review_scope_transaction"),
    )
    op.create_index(
        "ix_transaction_review_scope_state",
        "transaction_review_states",
        ["tenant_id", "review_state"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_transaction_review_scope_state", table_name="transaction_review_states")
    op.drop_table("transaction_review_states")
