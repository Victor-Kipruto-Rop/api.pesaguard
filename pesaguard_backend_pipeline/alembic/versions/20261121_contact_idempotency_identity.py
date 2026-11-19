"""Bind contact idempotency keys to a visitor identity."""

import sqlalchemy as sa
from alembic import op

revision = "20261121_contact_idempotency_identity"
down_revision = "20261120_contact_conversations"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "public_contact_enquiries",
        sa.Column("idempotency_client_fingerprint", sa.String(length=64), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("public_contact_enquiries", "idempotency_client_fingerprint")
