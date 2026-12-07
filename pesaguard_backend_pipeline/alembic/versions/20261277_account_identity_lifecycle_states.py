"""Represent disabled and deletion-pending identity states explicitly."""

import sqlalchemy as sa
from alembic import op


revision = "20261277_account_identity_lifecycle_states"
down_revision = "20261276_account_lifecycle_requests"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("iam_user_identities") as batch_op:
        batch_op.drop_constraint("ck_iam_user_identity_status", type_="check")
        batch_op.create_check_constraint(
            "ck_iam_user_identity_status",
            "status IN ('INVITED', 'PENDING_VERIFICATION', 'ACTIVE', 'SUSPENDED', "
            "'LOCKED', 'DISABLED', 'DEACTIVATED', 'DELETION_PENDING', 'DELETED')",
        )

    op.execute(sa.text("""
        UPDATE iam_user_identities
        SET status = 'DISABLED'
        WHERE EXISTS (
            SELECT 1
            FROM user_accounts
            WHERE user_accounts.id = iam_user_identities.user_id
              AND user_accounts.tenant_id = iam_user_identities.tenant_id
              AND user_accounts.status = 'disabled'
        )
    """))
    op.execute(sa.text("""
        UPDATE iam_user_identities
        SET status = 'DELETION_PENDING'
        WHERE EXISTS (
            SELECT 1
            FROM user_accounts
            WHERE user_accounts.id = iam_user_identities.user_id
              AND user_accounts.tenant_id = iam_user_identities.tenant_id
              AND user_accounts.status = 'deletion_pending'
        )
    """))


def downgrade() -> None:
    op.execute(sa.text("""
        UPDATE iam_user_identities
        SET status = 'SUSPENDED'
        WHERE status IN ('DISABLED', 'DELETION_PENDING')
    """))
    with op.batch_alter_table("iam_user_identities") as batch_op:
        batch_op.drop_constraint("ck_iam_user_identity_status", type_="check")
        batch_op.create_check_constraint(
            "ck_iam_user_identity_status",
            "status IN ('INVITED', 'PENDING_VERIFICATION', 'ACTIVE', 'SUSPENDED', "
            "'LOCKED', 'DEACTIVATED', 'DELETED')",
        )
