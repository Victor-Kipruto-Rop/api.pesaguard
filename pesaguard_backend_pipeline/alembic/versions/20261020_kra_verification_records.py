"""Add KRA verification records and audit evidence for onboarding checks."""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = "20261020_kra_verification_records"
down_revision = "20261020_organization_verification"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "kra_verification_records",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("tenant_id", sa.String(), nullable=False),
        sa.Column("organization_id", sa.String(), nullable=True),
        sa.Column("pin_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("declared_legal_name", sa.String(length=255), nullable=True),
        sa.Column("taxpayer_name", sa.String(length=255), nullable=True),
        sa.Column("verification_status", sa.String(length=32), nullable=False, server_default="pending_review"),
        sa.Column("provider_status", sa.String(length=32), nullable=False, server_default="pending_review"),
        sa.Column("provider_reason", sa.String(length=128), nullable=True),
        sa.Column("correlation_id", sa.String(length=128), nullable=True),
        sa.Column("evidence_reference", sa.String(length=512), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_kra_verification_tenant"),
        sa.CheckConstraint(
            "verification_status IN ('verified', 'mismatch', 'invalid', 'pending_review', 'service_unavailable')",
            name="ck_kra_verification_status",
        ),
        sa.CheckConstraint(
            "provider_status IN ('verified', 'mismatch', 'invalid', 'pending_review', 'service_unavailable')",
            name="ck_kra_verification_provider_status",
        ),
    )
    op.create_index(
        "ix_kra_verification_records_tenant_org",
        "kra_verification_records",
        ["tenant_id", "organization_id"],
    )
    op.create_index(
        "ix_kra_verification_records_status",
        "kra_verification_records",
        ["tenant_id", "verification_status"],
    )


def downgrade() -> None:
    op.drop_index("ix_kra_verification_records_status", table_name="kra_verification_records")
    op.drop_index("ix_kra_verification_records_tenant_org", table_name="kra_verification_records")
    op.drop_table("kra_verification_records")
