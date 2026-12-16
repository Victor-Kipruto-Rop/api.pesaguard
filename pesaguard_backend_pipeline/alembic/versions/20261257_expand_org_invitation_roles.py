"""Allow Analyst and Auditor organization invitations."""

from alembic import op
import sqlalchemy as sa


revision = "20261257_expand_org_invitation_roles"
down_revision = "20261256_scope_user_account_canonical_email"
branch_labels = None
depends_on = None


_ROLE_CHECK = "role IN ('admin', 'finance', 'read-only', 'analyst', 'auditor')"


def upgrade() -> None:
    with op.batch_alter_table("organization_invitations") as batch_op:
        batch_op.drop_constraint("ck_org_invitations_role", type_="check")
        batch_op.create_check_constraint("ck_org_invitations_role", _ROLE_CHECK)


def downgrade() -> None:
    has_new_role = op.get_bind().execute(sa.text(
        "SELECT 1 FROM organization_invitations "
        "WHERE role IN ('analyst', 'auditor') LIMIT 1"
    )).first()
    if has_new_role:
        raise RuntimeError(
            "Cannot downgrade invitation roles while Analyst or Auditor invitations exist."
        )
    with op.batch_alter_table("organization_invitations") as batch_op:
        batch_op.drop_constraint("ck_org_invitations_role", type_="check")
        batch_op.create_check_constraint(
            "ck_org_invitations_role",
            "role IN ('admin', 'finance', 'read-only')",
        )
