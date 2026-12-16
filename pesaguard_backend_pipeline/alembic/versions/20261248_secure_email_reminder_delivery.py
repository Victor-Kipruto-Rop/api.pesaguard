"""Add encrypted delivery capabilities for secure email reminders."""

from alembic import op
import sqlalchemy as sa


revision = "20261248_secure_email_reminder_delivery"
down_revision = "20261247_merge_mpesa_heads"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "communication_notifications",
        sa.Column(
            "provider_outcome",
            sa.String(length=32),
            nullable=False,
            server_default="not_submitted",
        ),
    )
    op.add_column(
        "communication_notifications",
        sa.Column("provider_outcome_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "communication_notifications",
        sa.Column("first_provider_attempt_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "communication_notifications",
        sa.Column("provider_reconciliation_due_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "communication_notifications",
        sa.Column("last_provider_error_code", sa.String(length=64), nullable=True),
    )
    with op.batch_alter_table("communication_notifications") as batch_op:
        batch_op.create_check_constraint(
            "ck_communication_notification_provider_outcome",
            "provider_outcome IN ('not_submitted', 'submission_rejected', 'accepted', "
            "'outcome_unknown', 'delivered', 'bounced', 'complained', 'failed')",
        )
    op.create_table(
        "communication_email_delivery_capabilities",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("notification_id", sa.String(length=64), nullable=False),
        sa.Column("purpose", sa.String(length=64), nullable=False),
        sa.Column("recipient_binding_hash", sa.String(length=64), nullable=False),
        sa.Column("related_token_id", sa.String(length=64), nullable=True),
        sa.Column("related_invitation_id", sa.String(length=64), nullable=True),
        sa.Column("key_version", sa.Integer(), nullable=False),
        sa.Column("nonce", sa.LargeBinary(length=12), nullable=False),
        sa.Column("ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.CheckConstraint(
            "purpose IN ('email_verification_reminder', 'invitation_expiring')",
            name="ck_email_delivery_capability_purpose",
        ),
        sa.CheckConstraint(
            "(related_token_id IS NOT NULL AND related_invitation_id IS NULL) OR "
            "(related_token_id IS NULL AND related_invitation_id IS NOT NULL)",
            name="ck_email_delivery_capability_resource",
        ),
        sa.CheckConstraint("key_version > 0", name="ck_email_delivery_capability_key_version"),
        sa.ForeignKeyConstraint(
            ["notification_id"],
            ["communication_notifications.id"],
            name="fk_email_delivery_capability_notification",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["related_token_id"],
            ["communication_otp_challenges.id"],
            name="fk_email_delivery_capability_otp",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["related_invitation_id"],
            ["organization_invitations.id"],
            name="fk_email_delivery_capability_invitation",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "notification_id",
            name="uq_email_delivery_capability_notification",
        ),
    )
    op.create_index(
        "ix_email_delivery_capability_tenant_expiry",
        "communication_email_delivery_capabilities",
        ["tenant_id", "expires_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_email_delivery_capability_tenant_expiry",
        table_name="communication_email_delivery_capabilities",
    )
    op.drop_table("communication_email_delivery_capabilities")
    with op.batch_alter_table("communication_notifications") as batch_op:
        batch_op.drop_constraint(
            "ck_communication_notification_provider_outcome",
            type_="check",
        )
    op.drop_column("communication_notifications", "last_provider_error_code")
    op.drop_column("communication_notifications", "provider_reconciliation_due_at")
    op.drop_column("communication_notifications", "first_provider_attempt_at")
    op.drop_column("communication_notifications", "provider_outcome_at")
    op.drop_column("communication_notifications", "provider_outcome")
