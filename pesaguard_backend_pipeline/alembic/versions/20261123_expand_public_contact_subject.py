"""Expand public contact subject storage to match the API contract."""

import sqlalchemy as sa
from alembic import op


revision = "20261123_expand_public_contact_subject"
down_revision = "20261122_sales_support_workflows"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "sqlite":
        with op.batch_alter_table("public_contact_enquiries", recreate="always") as batch:
            batch.alter_column(
                "subject",
                existing_type=sa.String(length=80),
                type_=sa.String(length=160),
                existing_nullable=False,
            )
    else:
        op.alter_column(
            "public_contact_enquiries",
            "subject",
            existing_type=sa.String(length=80),
            type_=sa.String(length=160),
            existing_nullable=False,
        )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "sqlite":
        with op.batch_alter_table("public_contact_enquiries", recreate="always") as batch:
            batch.alter_column(
                "subject",
                existing_type=sa.String(length=160),
                type_=sa.String(length=80),
                existing_nullable=False,
            )
    else:
        op.alter_column(
            "public_contact_enquiries",
            "subject",
            existing_type=sa.String(length=160),
            type_=sa.String(length=80),
            existing_nullable=False,
        )
