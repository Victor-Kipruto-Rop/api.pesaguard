"""Persist onboarding workspace scope and team invitations."""

from alembic import op
import sqlalchemy as sa


revision = "20261204_onboarding_workspace_persistence"
down_revision = "20261203_add_optional_onboarding_evidence_types"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "sqlite":
        with op.batch_alter_table(
            "onboarding_evidence_documents",
            recreate="always",
        ) as batch_op:
            batch_op.add_column(sa.Column("organization_id", sa.String(length=128), nullable=True))
            batch_op.drop_constraint("ck_onboarding_evidence_size", type_="check")
            batch_op.create_check_constraint(
                "ck_onboarding_evidence_size",
                "size_bytes > 0 AND size_bytes <= 10485760",
            )
    else:
        op.add_column(
            "onboarding_evidence_documents",
            sa.Column("organization_id", sa.String(length=128), nullable=True),
        )
        op.drop_constraint("ck_onboarding_evidence_size", "onboarding_evidence_documents", type_="check")
        op.create_check_constraint(
            "ck_onboarding_evidence_size",
            "onboarding_evidence_documents",
            "size_bytes > 0 AND size_bytes <= 10485760",
        )

    op.create_table(
        "organization_invitations",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("organization_id", sa.String(length=128), nullable=False),
        sa.Column("email", sa.String(length=254), nullable=False),
        sa.Column("role", sa.String(length=32), nullable=False),
        sa.Column("token_digest", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False, server_default="pending"),
        sa.Column("provider_status", sa.String(length=16), nullable=False, server_default="unknown"),
        sa.Column("invited_by_user_id", sa.String(length=128), nullable=False),
        sa.Column("accepted_by_user_id", sa.String(length=128), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("accepted_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("token_digest", name="uq_org_invitations_token_digest"),
        sa.CheckConstraint("length(trim(tenant_id)) > 0", name="ck_org_invitations_tenant_nonempty"),
        sa.CheckConstraint("length(trim(organization_id)) > 0", name="ck_org_invitations_org_nonempty"),
        sa.CheckConstraint("length(trim(email)) > 0", name="ck_org_invitations_email_nonempty"),
        sa.CheckConstraint("role IN ('admin', 'finance', 'read-only')", name="ck_org_invitations_role"),
        sa.CheckConstraint("status IN ('pending', 'accepted', 'revoked', 'expired')", name="ck_org_invitations_status"),
        sa.CheckConstraint("provider_status IN ('unknown', 'accepted', 'failed')", name="ck_org_invitations_provider_status"),
    )
    op.create_index(
        "ix_org_invitations_tenant_org_status",
        "organization_invitations",
        ["tenant_id", "organization_id", "status"],
    )
    op.create_index(
        "ix_org_invitations_tenant_email",
        "organization_invitations",
        ["tenant_id", "email"],
    )
    op.create_index(
        "uq_org_invitations_pending_email",
        "organization_invitations",
        ["tenant_id", "organization_id", "email"],
        unique=True,
        postgresql_where=sa.text("status = 'pending'"),
        sqlite_where=sa.text("status = 'pending'"),
    )


def downgrade() -> None:
    op.drop_index("uq_org_invitations_pending_email", table_name="organization_invitations")
    op.drop_index("ix_org_invitations_tenant_email", table_name="organization_invitations")
    op.drop_index("ix_org_invitations_tenant_org_status", table_name="organization_invitations")
    op.drop_table("organization_invitations")

    bind = op.get_bind()
    if bind.dialect.name == "sqlite":
        with op.batch_alter_table(
            "onboarding_evidence_documents",
            recreate="always",
        ) as batch_op:
            batch_op.drop_constraint("ck_onboarding_evidence_size", type_="check")
            batch_op.create_check_constraint(
                "ck_onboarding_evidence_size",
                "size_bytes > 0 AND size_bytes <= 5242880",
            )
            batch_op.drop_column("organization_id")
    else:
        op.drop_constraint("ck_onboarding_evidence_size", "onboarding_evidence_documents", type_="check")
        op.create_check_constraint(
            "ck_onboarding_evidence_size",
            "onboarding_evidence_documents",
            "size_bytes > 0 AND size_bytes <= 5242880",
        )
        op.drop_column("onboarding_evidence_documents", "organization_id")
