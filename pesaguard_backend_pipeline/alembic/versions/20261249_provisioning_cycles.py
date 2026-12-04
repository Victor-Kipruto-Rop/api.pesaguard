"""Track explicit onboarding provisioning cycles."""
from alembic import op
import sqlalchemy as sa

revision = "20261249_provisioning_cycles"
down_revision = "20261248_secure_email_reminder_delivery"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("onboarding_provisioning_jobs") as batch_op:
        batch_op.add_column(sa.Column("cycle_number", sa.Integer(), nullable=False, server_default="1"))
        batch_op.add_column(sa.Column("started_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.create_check_constraint("ck_onboarding_provisioning_cycle", "cycle_number > 0")


def downgrade() -> None:
    with op.batch_alter_table("onboarding_provisioning_jobs") as batch_op:
        batch_op.drop_constraint("ck_onboarding_provisioning_cycle", type_="check")
        batch_op.drop_column("started_at")
        batch_op.drop_column("cycle_number")
