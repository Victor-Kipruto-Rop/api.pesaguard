"""Allow complete generated audit IDs in the audit outbox."""

from alembic import op
import sqlalchemy as sa


revision = "20261208_expand_audit_outbox_id"
down_revision = "20261207_mpesa_operations"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("audit_outbox_entries") as batch_op:
        batch_op.alter_column(
            "audit_id",
            existing_type=sa.String(length=37),
            type_=sa.String(length=38),
            existing_nullable=False,
        )


def downgrade() -> None:
    # Keep the widened column because generated audit IDs already use all 38 characters.
    pass
