"""Track the send timestamp on active OTP challenges."""

from alembic import op
import sqlalchemy as sa


revision = "20261125_add_otp_last_sent_at"
down_revision = "20261124_add_email_notification_audit"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("communication_otp_challenges") as batch:
        batch.add_column(sa.Column("last_sent_at", sa.DateTime(timezone=True), nullable=True))
    op.execute(
        sa.text(
            "UPDATE communication_otp_challenges "
            "SET last_sent_at = created_at WHERE last_sent_at IS NULL"
        )
    )
    with op.batch_alter_table("communication_otp_challenges") as batch:
        batch.alter_column(
            "last_sent_at",
            existing_type=sa.DateTime(timezone=True),
            nullable=False,
            existing_nullable=True,
        )


def downgrade() -> None:
    with op.batch_alter_table("communication_otp_challenges") as batch:
        batch.drop_column("last_sent_at")
