"""Align audit outbox foreign-key length with generated audit IDs."""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = "20261032_fix_audit_outbox_id_length"
down_revision = "20261031_provider_registration_runtime"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.alter_column(
        "audit_outbox_entries",
        "audit_id",
        existing_type=sa.String(length=37),
        type_=sa.String(length=38),
        existing_nullable=False,
    )


def downgrade() -> None:
    op.alter_column(
        "audit_outbox_entries",
        "audit_id",
        existing_type=sa.String(length=38),
        type_=sa.String(length=37),
        existing_nullable=False,
    )
