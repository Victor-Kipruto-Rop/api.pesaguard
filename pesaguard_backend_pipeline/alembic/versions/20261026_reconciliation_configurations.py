"""Persist versioned tenant reconciliation configurations."""

from __future__ import annotations

import os

from alembic import op
import sqlalchemy as sa


revision = "20261026_reconciliation_configurations"
down_revision = "20261025_auth_mfa_challenge_runtime_grants"
branch_labels = None
depends_on = None


def _application_role(bind: sa.engine.Connection) -> str:
    role_name = os.getenv("PESAGUARD_APPLICATION_DB_ROLE", "").strip()
    if not role_name:
        raise RuntimeError("PESAGUARD_APPLICATION_DB_ROLE must name the dashboard runtime role")
    role = bind.execute(
        sa.text("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = :role_name"),
        {"role_name": role_name},
    ).one_or_none()
    if role is None or role[0] or role[1]:
        raise RuntimeError(
            "PESAGUARD_APPLICATION_DB_ROLE must be a non-superuser, non-BYPASSRLS role"
        )
    elevated_membership = bind.execute(
        sa.text(
            "SELECT EXISTS (SELECT 1 FROM pg_roles AS elevated "
            "WHERE (elevated.rolsuper OR elevated.rolbypassrls) "
            "AND pg_has_role(:role_name, elevated.oid, 'MEMBER'))"
        ),
        {"role_name": role_name},
    ).scalar_one()
    if elevated_membership:
        raise RuntimeError(
            "PESAGUARD_APPLICATION_DB_ROLE must not inherit elevated database privileges"
        )
    return bind.dialect.identifier_preparer.quote(role_name)


def upgrade() -> None:
    bind = op.get_bind()
    op.create_table(
        "reconciliation_configurations",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("configuration", sa.JSON(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("idempotency_key", sa.String(length=255), nullable=True),
        sa.Column("request_sha256", sa.String(length=64), nullable=True),
        sa.Column("created_by", sa.String(length=128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint(
            "tenant_id IS NOT NULL AND tenant_id <> ''",
            name="ck_reconciliation_configuration_tenant",
        ),
        sa.CheckConstraint(
            "version >= 1",
            name="ck_reconciliation_configuration_version",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "tenant_id",
            "version",
            name="uq_reconciliation_configuration_tenant_version",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "idempotency_key",
            name="uq_reconciliation_configuration_idempotency",
        ),
    )
    op.create_index(
        "uq_reconciliation_configuration_active_tenant",
        "reconciliation_configurations",
        ["tenant_id"],
        unique=True,
        postgresql_where=sa.text("is_active"),
        sqlite_where=sa.text("is_active = 1"),
    )
    op.create_index(
        "ix_reconciliation_configurations_tenant_created",
        "reconciliation_configurations",
        ["tenant_id", "created_at"],
    )

    if bind.dialect.name != "postgresql":
        return

    role = _application_role(bind)
    table = bind.dialect.identifier_preparer.quote("reconciliation_configurations")
    tenant_predicate = "tenant_id = NULLIF(current_setting('app.tenant_id', true), '')"
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY pesaguard_tenant_isolation ON {table} "
        f"USING ({tenant_predicate}) WITH CHECK ({tenant_predicate})"
    )
    op.execute(
        f"CREATE POLICY pesaguard_tenant_guard ON {table} AS RESTRICTIVE "
        f"USING ({tenant_predicate}) WITH CHECK ({tenant_predicate})"
    )
    owner_is_runtime = bind.execute(
        sa.text(
            "SELECT c.relowner = r.oid FROM pg_class AS c "
            "JOIN pg_namespace AS n ON n.oid = c.relnamespace "
            "JOIN pg_roles AS r ON r.rolname = :role_name "
            "WHERE n.nspname = 'public' AND c.relname = 'reconciliation_configurations'"
        ),
        {"role_name": os.getenv("PESAGUARD_APPLICATION_DB_ROLE", "").strip()},
    ).scalar_one()
    if owner_is_runtime:
        raise RuntimeError(
            "The dashboard runtime role must not own reconciliation configuration storage"
        )
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON TABLE {table} TO {role}")


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        role = _application_role(bind)
        table = bind.dialect.identifier_preparer.quote("reconciliation_configurations")
        op.execute(f"REVOKE SELECT, INSERT, UPDATE ON TABLE {table} FROM {role}")
    op.drop_index(
        "ix_reconciliation_configurations_tenant_created",
        table_name="reconciliation_configurations",
    )
    op.drop_index(
        "uq_reconciliation_configuration_active_tenant",
        table_name="reconciliation_configurations",
    )
    op.drop_table("reconciliation_configurations")
