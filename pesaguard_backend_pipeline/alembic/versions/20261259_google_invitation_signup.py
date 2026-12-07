"""Carry a validated organization invitation through Google sign-up."""

from alembic import op
import sqlalchemy as sa


revision = "20261259_google_invitation_signup"
down_revision = "20261258_org_invitation_recipient_name"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("google_oauth_states") as batch_op:
        batch_op.add_column(sa.Column("invitation_token_digest", sa.String(length=64), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("google_oauth_states") as batch_op:
        batch_op.drop_column("invitation_token_digest")
