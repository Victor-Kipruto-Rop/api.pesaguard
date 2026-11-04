"""Add encrypted Firebase Cloud Messaging device tokens."""

from alembic import op
import sqlalchemy as sa

revision = "20261104_add_device_fcm_tokens"
down_revision = "20261102_dq_measurement_semantics"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("user_devices", sa.Column("fcm_token_encrypted", sa.Text(), nullable=True))
    op.add_column("user_devices", sa.Column("fcm_token_updated_at", sa.DateTime(timezone=True), nullable=True))
    op.create_index(
        "ix_user_devices_fcm_token_updated",
        "user_devices",
        ["tenant_id", "fcm_token_updated_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_user_devices_fcm_token_updated", table_name="user_devices")
    op.drop_column("user_devices", "fcm_token_updated_at")
    op.drop_column("user_devices", "fcm_token_encrypted")
