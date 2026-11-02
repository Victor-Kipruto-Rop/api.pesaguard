"""Support runtime M-Pesa provider registration."""

from __future__ import annotations

import os

from alembic import op
import sqlalchemy as sa


revision = "20261031_provider_registration_runtime"
down_revision = "20261030_organization_profile_lookup_fields"
branch_labels = None
depends_on = None


def _application_role(bind: sa.engine.Connection) -> str:
    role = os.getenv("PESAGUARD_APPLICATION_DB_ROLE", "").strip()
    if not role:
        raise RuntimeError("PESAGUARD_APPLICATION_DB_ROLE must be configured")
    exists = bind.execute(
        sa.text("SELECT 1 FROM pg_roles WHERE rolname = :role"),
        {"role": role},
    ).scalar()
    if exists is None:
        raise RuntimeError(f"Database role does not exist: {role}")
    return bind.dialect.identifier_preparer.quote(role)


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return

    role = _application_role(bind)
    op.create_table(
        "provider_shortcode_routes",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("shortcode", sa.String(length=32), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("provider_id", sa.String(length=64), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("shortcode", name="uq_provider_shortcode_routes_shortcode"),
        sa.UniqueConstraint("provider_id", name="uq_provider_shortcode_routes_provider"),
    )
    op.create_index(
        "ix_provider_shortcode_routes_tenant",
        "provider_shortcode_routes",
        ["tenant_id"],
    )
    op.create_index(
        "ix_provider_shortcode_routes_provider_id",
        "provider_shortcode_routes",
        ["provider_id"],
    )
    op.execute(
        f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE "
        f"public.provider_shortcode_routes, public.payment_providers TO {role}"
    )
    op.execute(
        f"GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO {role}"
    )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return

    role = _application_role(bind)
    op.execute(
        f"REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLE "
        f"public.provider_shortcode_routes FROM {role}"
    )
    op.drop_index(
        "ix_provider_shortcode_routes_provider_id",
        table_name="provider_shortcode_routes",
    )
    op.drop_index(
        "ix_provider_shortcode_routes_tenant",
        table_name="provider_shortcode_routes",
    )
    op.drop_table("provider_shortcode_routes")
