"""Store the required recipient name for team invitations."""

from alembic import op
import sqlalchemy as sa


revision = "20261258_org_invitation_recipient_name"
down_revision = "20261257_expand_org_invitation_roles"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("organization_invitations") as batch_op:
        batch_op.add_column(sa.Column("invitee_name", sa.String(length=160), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("organization_invitations") as batch_op:
        batch_op.drop_column("invitee_name")
