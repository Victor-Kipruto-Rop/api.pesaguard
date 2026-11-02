"""Persist R2 object references and automated onboarding check results."""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = "20261024_onboarding_r2_checks"
down_revision = "20261023_onboarding_evidence"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.alter_column(
        "onboarding_evidence_documents",
        "encrypted_content",
        existing_type=sa.Text(),
        nullable=True,
    )
    op.add_column(
        "onboarding_evidence_documents",
        sa.Column("r2_key", sa.String(length=512), nullable=True),
    )
    op.add_column(
        "onboarding_evidence_documents",
        sa.Column("storage_status", sa.String(length=16), nullable=False, server_default="stored"),
    )
    op.create_check_constraint(
        "ck_onboarding_evidence_storage_status",
        "onboarding_evidence_documents",
        "storage_status IN ('processing', 'stored', 'failed')",
    )
    op.create_unique_constraint(
        "uq_onboarding_evidence_r2_key",
        "onboarding_evidence_documents",
        ["r2_key"],
    )
    op.add_column(
        "onboarding_verification_jobs",
        sa.Column("verification_checks", sa.JSON(), nullable=True),
    )


def downgrade() -> None:
    bind = op.get_bind()
    has_unencrypted_objects = bind.execute(
        sa.text(
            "SELECT EXISTS (SELECT 1 FROM onboarding_evidence_documents "
            "WHERE encrypted_content IS NULL)"
        )
    ).scalar_one()
    if has_unencrypted_objects:
        raise RuntimeError(
            "Cannot downgrade R2-only evidence rows without first exporting them to encrypted storage."
        )
    op.drop_column("onboarding_verification_jobs", "verification_checks")
    op.drop_constraint(
        "uq_onboarding_evidence_r2_key",
        "onboarding_evidence_documents",
        type_="unique",
    )
    op.drop_constraint(
        "ck_onboarding_evidence_storage_status",
        "onboarding_evidence_documents",
        type_="check",
    )
    op.drop_column("onboarding_evidence_documents", "storage_status")
    op.drop_column("onboarding_evidence_documents", "r2_key")
    op.alter_column(
        "onboarding_evidence_documents",
        "encrypted_content",
        existing_type=sa.Text(),
        nullable=False,
    )
