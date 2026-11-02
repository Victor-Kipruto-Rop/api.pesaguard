"""Create tenant-managed OIDC provider configuration."""

from alembic import op
import sqlalchemy as sa


revision = "20261002_create_oidc_providers"
down_revision = "20261001_add_user_devices"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    if not sa.inspect(bind).has_table("oidc_providers", schema="public"):
        op.create_table(
            "oidc_providers",
            sa.Column("id", sa.String(), nullable=False),
            sa.Column("tenant_id", sa.String(), nullable=False),
            sa.Column("provider_name", sa.String(), nullable=False),
            sa.Column("issuer", sa.String(), nullable=False),
            sa.Column("client_id", sa.String(), nullable=True),
            sa.Column("client_secret", sa.String(), nullable=True),
            sa.Column("authorization_endpoint", sa.String(), nullable=True),
            sa.Column("token_endpoint", sa.String(), nullable=True),
            sa.Column("userinfo_endpoint", sa.String(), nullable=True),
            sa.Column("jwks_uri", sa.String(), nullable=True),
            sa.Column("scopes", sa.JSON(), nullable=False, server_default="[]"),
            sa.Column("allowed_roles", sa.JSON(), nullable=False, server_default="[]"),
            sa.Column("auto_provision", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("claim_mapping", sa.JSON(), nullable=True, server_default="{}"),
            sa.Column("provider_metadata", sa.JSON(), nullable=True),
            sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column(
                "created_at",
                sa.DateTime(timezone=True),
                nullable=False,
                server_default=sa.func.now(),
            ),
            sa.Column(
                "updated_at",
                sa.DateTime(timezone=True),
                nullable=False,
                server_default=sa.func.now(),
            ),
            sa.CheckConstraint(
                "tenant_id IS NOT NULL AND tenant_id <> ''",
                name="ck_oidc_providers_tenant_id_nonempty",
            ),
            sa.PrimaryKeyConstraint("id"),
        )

    if bind.dialect.name == "postgresql":
        table = f"public.{bind.dialect.identifier_preparer.quote('oidc_providers')}"
        tenant_predicate = "tenant_id = NULLIF(current_setting('app.tenant_id', true), '')"
        policies = {
            row[0]
            for row in bind.execute(
                sa.text(
                    "SELECT policyname FROM pg_policies "
                    "WHERE schemaname = 'public' AND tablename = 'oidc_providers'"
                )
            )
        }
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        if "pesaguard_tenant_isolation" not in policies:
            op.execute(
                f"CREATE POLICY pesaguard_tenant_isolation ON {table} "
                f"USING ({tenant_predicate}) WITH CHECK ({tenant_predicate})"
            )
        if "pesaguard_tenant_guard" not in policies:
            op.execute(
                f"CREATE POLICY pesaguard_tenant_guard ON {table} AS RESTRICTIVE "
                f"USING ({tenant_predicate}) WITH CHECK ({tenant_predicate})"
            )


def downgrade() -> None:
    """Retain provider configuration because this revision may adopt an existing table."""
