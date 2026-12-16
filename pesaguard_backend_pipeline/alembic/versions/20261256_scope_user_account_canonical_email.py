"""Scope canonical email uniqueness by tenant.

Revision ID: 20261256_scope_user_account_canonical_email
Revises: 20261255_reconciliation_batch_runs
Create Date: 2026-12-04
"""

from alembic import op


revision = "20261256_scope_user_account_canonical_email"
down_revision = "20261255_reconciliation_batch_runs"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_index(
        "uq_user_accounts_canonical_email",
        table_name="user_accounts",
        if_exists=True,
    )
    op.create_index(
        "uq_user_accounts_tenant_canonical_email",
        "user_accounts",
        ["tenant_id", "canonical_email"],
        unique=True,
        if_not_exists=True,
    )


def downgrade() -> None:
    # Revision 53 now creates this index. Keep it through a downgrade to 55;
    # restoring a global unique index would reject legitimate tenant accounts.
    pass
