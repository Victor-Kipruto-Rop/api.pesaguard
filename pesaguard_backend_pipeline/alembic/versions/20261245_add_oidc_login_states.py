"""Persist one-use state for tenant-scoped OIDC sign-in."""

from alembic import op
import sqlalchemy as sa


revision = "20261245_add_oidc_login_states"
down_revision = "20261244_public_contact_security_consent"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "oidc_login_states",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(), nullable=False),
        sa.Column("provider_id", sa.String(), nullable=False),
        sa.Column("nonce_hash", sa.String(length=64), nullable=False),
        sa.Column("pkce_verifier_encrypted", sa.Text(), nullable=False),
        sa.Column("next_path", sa.String(length=2048), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint(
            "tenant_id IS NOT NULL AND tenant_id <> ''",
            name="ck_oidc_login_states_tenant_id_nonempty",
        ),
        sa.ForeignKeyConstraint(
            ["provider_id"],
            ["oidc_providers.id"],
            name="fk_oidc_login_states_provider",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_oidc_login_states_provider_expiry",
        "oidc_login_states",
        ["provider_id", "expires_at"],
    )
    op.create_index(
        "ix_oidc_login_states_expires_at",
        "oidc_login_states",
        ["expires_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_oidc_login_states_expires_at", table_name="oidc_login_states")
    op.drop_index("ix_oidc_login_states_provider_expiry", table_name="oidc_login_states")
    op.drop_table("oidc_login_states")
