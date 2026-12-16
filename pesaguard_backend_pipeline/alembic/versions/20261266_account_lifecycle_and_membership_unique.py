"""Add explicit account status constraints and unique organization memberships."""

from alembic import op
import sqlalchemy as sa


revision = "20261266_account_lifecycle_and_membership_unique"
down_revision = "20261265_membership_access_requests"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        sa.text(
            "UPDATE user_accounts SET status = 'active' "
            "WHERE status NOT IN ("
            "'pending_verification', 'active', 'locked', 'suspended', "
            "'disabled', 'deactivated', 'deletion_pending', 'deleted'"
            ")"
        )
    )
    with op.batch_alter_table("user_accounts") as batch:
        batch.create_check_constraint(
            "ck_user_accounts_status",
            "status IN ('pending_verification', 'active', 'locked', 'suspended', "
            "'disabled', 'deactivated', 'deletion_pending', 'deleted')",
        )

    bind = op.get_bind()
    rows = bind.execute(sa.text(
        "SELECT id, tenant_id, organization_id, user_id, created_at "
        "FROM organization_memberships "
        "ORDER BY tenant_id, organization_id, user_id, created_at, id"
    )).mappings()
    seen: set[tuple[str, str, str]] = set()
    duplicate_ids: list[str] = []
    for row in rows:
        key = (str(row["tenant_id"]), str(row["organization_id"]), str(row["user_id"]))
        if key in seen:
            duplicate_ids.append(str(row["id"]))
        else:
            seen.add(key)
    for duplicate_id in duplicate_ids:
        bind.execute(
            sa.text("DELETE FROM organization_memberships WHERE id = :id"),
            {"id": duplicate_id},
        )

    with op.batch_alter_table("organization_memberships") as batch:
        batch.create_unique_constraint(
            "uq_organization_membership_user_org",
            ["tenant_id", "organization_id", "user_id"],
        )


def downgrade() -> None:
    with op.batch_alter_table("organization_memberships") as batch:
        batch.drop_constraint(
            "uq_organization_membership_user_org",
            type_="unique",
        )
    with op.batch_alter_table("user_accounts") as batch:
        batch.drop_constraint("ck_user_accounts_status", type_="check")
