"""Track private Cloudflare R2 object keys for onboarding evidence."""

from alembic import op
import sqlalchemy as sa


revision = "20261129_add_document_object_keys"
down_revision = "20261128_google_oidc_sign_in"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "onboarding_evidence_documents",
        sa.Column("object_key", sa.String(length=1024), nullable=True),
    )
    op.create_index(
        "ix_onboarding_evidence_object_key",
        "onboarding_evidence_documents",
        ["object_key"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_onboarding_evidence_object_key",
        table_name="onboarding_evidence_documents",
    )
    op.drop_column("onboarding_evidence_documents", "object_key")
