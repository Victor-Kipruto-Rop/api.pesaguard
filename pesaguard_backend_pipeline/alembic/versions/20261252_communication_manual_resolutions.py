"""Persist evidence-based notification provider resolutions."""

from alembic import op
import sqlalchemy as sa


revision = "20261252_communication_manual_resolutions"
down_revision = "20261251_stage_invitation_delivery_capabilities"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "communication_manual_resolutions",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("notification_id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("notification_type", sa.String(length=128), nullable=True),
        sa.Column("recipient_hash", sa.String(length=64), nullable=False),
        sa.Column("previous_notification_status", sa.String(length=32), nullable=False),
        sa.Column("new_notification_status", sa.String(length=32), nullable=False),
        sa.Column("previous_provider_outcome", sa.String(length=32), nullable=False),
        sa.Column("new_provider_outcome", sa.String(length=32), nullable=False),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("operator_id", sa.String(length=128), nullable=False),
        sa.Column("reason", sa.String(length=512), nullable=False),
        sa.Column("evidence_reference", sa.String(length=512), nullable=False),
        sa.Column("provider_message_id", sa.String(length=255), nullable=True),
        sa.Column("subsequent_action", sa.String(length=32), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("request_hash", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.CheckConstraint(
            "action IN ('confirm_accepted', 'confirm_delivered', 'confirm_failed', "
            "'confirm_rejected', 'confirm_no_submission', 'schedule_retry', "
            "'keep_unresolved', 'close_investigation')",
            name="ck_communication_manual_resolution_action",
        ),
        sa.ForeignKeyConstraint(
            ["notification_id"],
            ["communication_notifications.id"],
            name="fk_communication_manual_resolution_notification",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "notification_id",
            "idempotency_key",
            name="uq_communication_manual_resolution_idempotency",
        ),
    )
    op.create_index(
        "ix_communication_manual_resolution_notification_created",
        "communication_manual_resolutions",
        ["notification_id", "created_at"],
    )


def downgrade() -> None:
    bind = op.get_bind()
    count = bind.execute(
        sa.text("SELECT COUNT(*) FROM communication_manual_resolutions")
    ).scalar_one()
    if count:
        raise RuntimeError(
            "manual resolution evidence exists; use a forward migration instead of dropping it"
        )
    op.drop_index(
        "ix_communication_manual_resolution_notification_created",
        table_name="communication_manual_resolutions",
    )
    op.drop_table("communication_manual_resolutions")
