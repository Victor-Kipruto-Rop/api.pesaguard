"""Stage original invitation tokens for expiry reminder delivery."""

from alembic import op
import sqlalchemy as sa


revision = "20261251_stage_invitation_delivery_capabilities"
down_revision = "20261250_mpesa_callback_inbox"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("communication_email_delivery_capabilities") as batch_op:
        batch_op.alter_column(
            "notification_id",
            existing_type=sa.String(length=64),
            nullable=True,
        )
        batch_op.add_column(sa.Column("event_id", sa.String(length=384), nullable=True))
        batch_op.add_column(
            sa.Column(
                "aad_version",
                sa.Integer(),
                nullable=False,
                server_default="1",
            )
        )
        batch_op.create_unique_constraint(
            "uq_email_delivery_capability_event",
            ["tenant_id", "event_id"],
        )
        batch_op.create_check_constraint(
            "ck_email_delivery_capability_notification",
            "(related_token_id IS NOT NULL AND notification_id IS NOT NULL) OR "
            "(related_token_id IS NULL AND related_invitation_id IS NOT NULL)",
        )
        batch_op.create_check_constraint(
            "ck_email_delivery_capability_aad_version",
            "(aad_version = 1 AND event_id IS NULL) OR "
            "(aad_version = 2 AND event_id IS NOT NULL)",
        )


def downgrade() -> None:
    with op.batch_alter_table("communication_email_delivery_capabilities") as batch_op:
        batch_op.drop_constraint(
            "ck_email_delivery_capability_aad_version",
            type_="check",
        )
        batch_op.drop_constraint(
            "ck_email_delivery_capability_notification",
            type_="check",
        )
        batch_op.drop_constraint(
            "uq_email_delivery_capability_event",
            type_="unique",
        )
        batch_op.drop_column("aad_version")
        batch_op.drop_column("event_id")
        batch_op.alter_column(
            "notification_id",
            existing_type=sa.String(length=64),
            nullable=False,
        )
