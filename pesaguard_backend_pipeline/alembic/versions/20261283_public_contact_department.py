"""Persist the department assigned to a public contact enquiry."""

from alembic import op
import sqlalchemy as sa


revision = "20261283_public_contact_department"
down_revision = "20261282_expected_payment_method"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "public_contact_enquiries",
        sa.Column("department_id", sa.String(length=128), nullable=True),
    )


def downgrade() -> None:
    connection = op.get_bind()
    if connection.execute(
        sa.text(
            "SELECT 1 FROM public_contact_enquiries "
            "WHERE department_id IS NOT NULL LIMIT 1"
        )
    ).first() is not None:
        raise RuntimeError("Contact department assignments exist; downgrade would discard them.")
    op.drop_column("public_contact_enquiries", "department_id")
