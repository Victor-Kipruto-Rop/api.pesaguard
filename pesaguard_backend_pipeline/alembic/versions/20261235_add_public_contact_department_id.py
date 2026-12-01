"""Add department_id to public contact enquiries."""

from alembic import op
import sqlalchemy as sa

revision = "20261235_public_contact_department_id"
down_revision = "20261234_auth_email_delivery_tracking"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "public_contact_enquiries",
        sa.Column("department_id", sa.String(length=128), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("public_contact_enquiries", "department_id")
